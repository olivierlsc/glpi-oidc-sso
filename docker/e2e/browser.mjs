#!/usr/bin/env node
/**
 * End-to-end scenarios of plan lot 7, in a real headless Chrome (cookies, SameSite, meta refresh
 * and scripts behave as in a browser). Test stack only: docker/e2e.sh up, install, then
 * docker/e2e/glpi.php "provider" on each GLPI.
 *
 *   node docker/e2e/browser.mjs <11|12> [scenario...]
 *
 * Environment: E2E_PROJECT (compose project), CHROME (binary), KEYCLOAK_ADMIN_PASSWORD.
 * Dummy credentials only. Exit status 1 when a scenario fails.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Olivier LIN-SI-CHENG
 */
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHmac } from 'node:crypto';

const version = process.argv[2];
if (!['11', '12'].includes(version)) {
    console.error('usage: browser.mjs <11|12> [scenario...]');
    process.exit(2);
}
const only = process.argv.slice(3);
const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const base = `http://localhost:180${version === '11' ? '11' : '12'}`;
const keycloak = 'http://keycloak.test:18080';
const password = 'oidcsso-test-password';
const totpSecret = 'JBSWY3DPEHPK3PXP';

// --- helpers on the test stack ---------------------------------------------------------------

function glpi(...args) {
    const out = execFileSync(join(root, 'docker/e2e.sh'), ['compose', 'exec', '-T', `glpi${version}`, 'php', '--', ...args], {
        input: readFileSync(join(root, 'docker/e2e/glpi.php')),
        encoding: 'utf8',
    });
    return JSON.parse(out);
}

function compose(...args) {
    execFileSync(join(root, 'docker/e2e.sh'), ['compose', ...args], { stdio: 'ignore' });
}

async function keycloakAdmin(method, path) {
    const token = await fetch(`http://127.0.0.1:18080/realms/master/protocol/openid-connect/token`, {
        method: 'POST',
        headers: { Host: 'keycloak.test:18080' },
        body: new URLSearchParams({
            grant_type: 'password', client_id: 'admin-cli', username: 'admin',
            password: process.env.KEYCLOAK_ADMIN_PASSWORD ?? 'oidcsso-test-admin',
        }),
    }).then((r) => r.json());
    const response = await fetch(`http://127.0.0.1:18080/admin/realms/oidcsso${path}`, {
        method, headers: { Authorization: `Bearer ${token.access_token}`, Host: 'keycloak.test:18080' },
    });
    return response.status === 204 ? null : response.json();
}

function totp(secret, offset = 0) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const c of secret) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
    const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30) + offset));
    const hmac = createHmac('sha1', key).update(counter).digest();
    const o = hmac[hmac.length - 1] & 0xf;
    return String((hmac.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, '0');
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- minimal Chrome DevTools Protocol client --------------------------------------------------

class Browser {
    /** Chrome can be slow to start on shared CI runners: longer wait, then up to two new attempts. */
    static async launch(attempts = 3) {
        for (let attempt = 1; ; attempt++) {
            try {
                return await Browser.launchOnce();
            } catch (e) {
                if (attempt >= attempts) throw e;
                console.log(`Chrome launch failed (${e.message}), attempt ${attempt + 1} of ${attempts}`);
            }
        }
    }

    static async launchOnce() {
        const profile = mkdtempSync(join(tmpdir(), 'oidcsso-chrome-'));
        const proc = spawn(process.env.CHROME ?? 'google-chrome', [
            '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
            '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--lang=en-US', '--accept-lang=en-US',
            '--host-resolver-rules=MAP keycloak.test 127.0.0.1', 'about:blank',
        ], { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, LANG: 'en_US.UTF-8', LANGUAGE: 'en_US' } });
        const wsUrl = await new Promise((resolve, reject) => {
            let buffer = '';
            const timer = setTimeout(() => {
                proc.kill('SIGKILL');
                rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
                reject(new Error('Chrome did not start'));
            }, 60000);
            proc.stderr.on('data', (d) => {
                buffer += d;
                const m = buffer.match(/DevTools listening on (ws:\S+)/);
                if (m) {
                    clearTimeout(timer);
                    resolve(m[1]);
                }
            });
        });
        const b = new Browser(proc, profile, new WebSocket(wsUrl));
        await new Promise((r) => b.ws.addEventListener('open', r, { once: true }));
        const { targetInfos } = await b.send('Target.getTargets');
        const page = targetInfos.find((t) => t.type === 'page');
        b.session = (await b.send('Target.attachToTarget', { targetId: page.targetId, flatten: true })).sessionId;
        await b.send('Page.enable', {}, b.session);
        return b;
    }

    constructor(proc, profile, ws) {
        Object.assign(this, { proc, profile, ws, id: 0, pending: new Map() });
        ws.addEventListener('message', (event) => {
            const msg = JSON.parse(event.data);
            if (msg.id && this.pending.has(msg.id)) {
                const { resolve, reject } = this.pending.get(msg.id);
                this.pending.delete(msg.id);
                msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
            }
        });
    }

    send(method, params = {}, sessionId = undefined) {
        const id = ++this.id;
        this.ws.send(JSON.stringify({ id, method, params, sessionId }));
        return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
    }

    async eval(expression) {
        const r = await this.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, this.session);
        return r.result.value;
    }

    async goto(url) {
        await this.send('Page.navigate', { url }, this.session);
        await this.settle();
    }

    /** Waits until the document is complete and the URL no longer changes (redirects, refresh). */
    async settle(timeout = 20000) {
        const end = Date.now() + timeout;
        let last = '';
        let stable = 0;
        while (Date.now() < end) {
            await sleep(250);
            let state;
            try {
                state = await this.eval('location.href + " " + document.readyState');
            } catch {
                continue;
            }
            if (state === last && state.endsWith('complete')) {
                if (++stable >= 4) return;
            } else {
                stable = 0;
                last = state;
            }
        }
    }

    url() { return this.eval('location.href'); }
    text() { return this.eval('document.body ? document.body.innerText : ""'); }

    async click(selector) {
        const ok = await this.eval(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); if (!e) return false; e.click(); return true; })()`);
        if (!ok) throw new Error(`No element ${selector} on ${await this.url()}`);
        await this.settle();
    }

    async fill(fields) {
        for (const [selector, value] of Object.entries(fields)) {
            const ok = await this.eval(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); if (!e) return false; e.value = ${JSON.stringify(value)}; return true; })()`);
            if (!ok) throw new Error(`No field ${selector} on ${await this.url()}`);
        }
    }

    async close() {
        try { await this.send('Browser.close'); } catch { /* already closed */ }
        if (this.proc.exitCode === null) {
            await new Promise((r) => { this.proc.once('exit', r); setTimeout(r, 5000); });
            this.proc.kill('SIGKILL');
        }
        // Chrome may still flush its profile for a moment after exiting.
        rmSync(this.profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    }
}

// --- building blocks ---------------------------------------------------------------------------

async function startSso(b, query = '') {
    await b.goto(`${base}/index.php?noAUTO=1${query}`);
    await b.click('a[href*="/plugins/oidcsso/login/1"]');
}

async function keycloakLogin(b, username) {
    const url = await b.url();
    if (!url.startsWith(keycloak)) throw new Error(`Expected the Keycloak form, got ${url}`);
    if (await b.eval('!!document.querySelector("#username") && !document.querySelector("#username").readOnly')) {
        await b.fill({ '#username': username });
    }
    await b.fill({ '#password': password });
    await b.click('#kc-login');
}

async function isLoggedIn(b) {
    await b.goto(`${base}/front/preference.php`);
    const url = await b.url();
    return url.includes('/front/preference.php') && !(await b.eval('!!document.querySelector("#login_name")'));
}

function errorCode(text) {
    if (process.env.E2E_DEBUG) console.error('--- page text:\n' + text.slice(0, 600));
    const m = text.match(/Reference:\s*(\S+)/);
    return m ? m[1] : null;
}

// --- scenarios ---------------------------------------------------------------------------------

const scenarios = {
    async 'first login provisions the user'(b) {
        await startSso(b, '&redirect=%2Ffront%2Fpreference.php');
        await keycloakLogin(b, 'alice');
        const url = await b.url();
        assert(url.startsWith(base) && url.includes('/front/preference.php'), `returned to the requested page (${url})`);
        const user = glpi('user', 'alice');
        assert(user && user.links.length === 1 && user.links[0].link_method === 'provisioned', 'alice provisioned and linked');
        assert(user.emails.includes('alice@example.test'), 'verified e-mail stored');
    },

    async 'second login reuses the account'(b) {
        const before = glpi('user', 'alice').id;
        await startSso(b);
        await keycloakLogin(b, 'alice');
        assert(await isLoggedIn(b), 'logged in');
        assert(glpi('user', 'alice').id === before, 'same GLPI user');
    },

    async 'unverified e-mail is not stored'(b) {
        await startSso(b);
        await keycloakLogin(b, 'bob');
        assert(await isLoggedIn(b), 'bob logged in');
        assert(glpi('user', 'bob').emails.length === 0, 'no e-mail stored for bob');
    },

    async 'existing user is linked by username'(b) {
        if (glpi('user', 'erin') === null) glpi('create-user', 'erin', 'Self-Service');
        await startSso(b);
        await keycloakLogin(b, 'erin');
        assert(await isLoggedIn(b), 'erin logged in');
        const user = glpi('user', 'erin');
        assert(user.links.length === 1 && user.links[0].link_method === 'username', `linked by username (${JSON.stringify(user.links)})`);
    },

    async 'privileged homonym is refused'(b) {
        glpi('unlink', 'glpi'); // a former GLPI 12 confirmation scenario may have linked it
        await startSso(b);
        await keycloakLogin(b, 'glpi');
        const code = errorCode(await b.text());
        assert(code === 'privileged_link_refused', `refused with privileged_link_refused (${code})`);
        assert(glpi('user', 'glpi').links.length === 0, 'super-admin not linked');
        assert(!(await isLoggedIn(b)), 'no session');
    },

    async 'inactive account is refused'(b) {
        if (glpi('user', 'dave') === null) glpi('create-user', 'dave', 'Self-Service');
        glpi('set-user', 'dave', 'is_active=0');
        await startSso(b);
        await keycloakLogin(b, 'dave');
        const code = errorCode(await b.text());
        assert(code === 'inactive', `refused with inactive (${code})`);
        assert(glpi('user', 'dave').links.length === 0, 'no link written');
        assert(!(await isLoggedIn(b)), 'no session');
        glpi('set-user', 'dave', 'is_active=1');
    },

    async 'account disabled at the provider never reaches GLPI'(b) {
        await startSso(b);
        await keycloakLogin(b, 'carol');
        const url = await b.url();
        assert(url.startsWith(keycloak), `stays on Keycloak (${url})`);
        assert(glpi('user', 'carol') === null, 'no GLPI user');
    },

    async 'GLPI second factor after the provider'(b) {
        glpi('totp', 'alice', totpSecret);
        try {
            await startSso(b);
            await keycloakLogin(b, 'alice');
            assert((await b.url()).includes('/plugins/oidcsso/mfa'), 'second factor asked');
            await b.fill({ '#oidcsso_totp_code': '000000' === totp(totpSecret) ? '111111' : '000000' });
            await b.click('form[action$="/mfa"] button[type=submit]');
            assert((await b.text()).includes('This code is not valid.'), 'wrong code refused');
            await b.fill({ '#oidcsso_totp_code': totp(totpSecret) });
            await b.click('form[action$="/mfa"] button[type=submit]');
            assert(await isLoggedIn(b), 'logged in after the right code');
        } finally {
            glpi('totp', 'alice', 'off');
        }
    },

    async 'automatic redirection and noAUTO'(b) {
        glpi('set-provider', 'is_auto_redirect=1');
        try {
            await b.goto(`${base}/index.php`);
            assert((await b.url()).startsWith(keycloak), 'login page follows the provider');
            await b.goto(`${base}/index.php?noAUTO=1`);
            assert((await b.url()).startsWith(base) && (await b.eval('!!document.querySelector("#login_name")')), 'noAUTO keeps the local form');
        } finally {
            glpi('set-provider', 'is_auto_redirect=0');
        }
    },

    async 'RP-initiated logout'(b) {
        await startSso(b);
        await keycloakLogin(b, 'alice');
        assert(await isLoggedIn(b), 'logged in');
        await b.goto(`${base}/front/logout.php?noAUTO=1`);
        const url = await b.url();
        assert(url.startsWith(`${base}/plugins/oidcsso/logout/complete`), `back on the signed-out page (${url})`);
        assert(!(await isLoggedIn(b)), 'GLPI session closed');
        await startSso(b);
        assert((await b.url()).startsWith(keycloak) && await b.eval('!!document.querySelector("#password")'), 'provider session closed: password asked again');
    },

    async 'back-channel logout'(b) {
        await startSso(b);
        await keycloakLogin(b, 'alice');
        assert(await isLoggedIn(b), 'logged in');
        const [user] = await keycloakAdmin('GET', '/users?username=alice&exact=true');
        await keycloakAdmin('POST', `/users/${user.id}/logout`);
        await sleep(1500);
        const revoked = glpi('sessions').filter((s) => s.date_revoked !== null);
        assert(revoked.length > 0, 'session marked revoked by the logout token');
        assert(!(await isLoggedIn(b)), 'GLPI session ended');
    },

    async 'local fallback while the provider is down'(b) {
        compose('stop', 'keycloak');
        try {
            // Without the discovery cache (1 h), the plugin has to reach the provider.
            compose('exec', '-T', `glpi${version}`, 'bin/console', 'cache:clear');
            await startSso(b);
            assert((await b.url()).startsWith(base), 'the browser stays on GLPI');
            const code = errorCode(await b.text());
            assert(['connect_failed', 'timeout'].includes(code), `plugin error page (${code})`);
            assert(await b.eval('!!document.querySelector(\'a[href*="noAUTO=1"]\')'), 'link to the local login');
            await b.goto(`${base}/index.php?noAUTO=1`);
            await b.fill({ '#login_name': 'glpi', '#login_password': 'glpi' });
            await b.click('button[name=submit]');
            assert(await isLoggedIn(b), 'local account still works');
        } finally {
            compose('start', 'keycloak');
            for (let i = 0; i < 60; i++) {
                const ok = await fetch(`http://127.0.0.1:18080/realms/oidcsso/.well-known/openid-configuration`, { headers: { Host: 'keycloak.test:18080' } }).then((r) => r.ok, () => false);
                if (ok) break;
                await sleep(2000);
            }
        }
    },

    // The plugin offers no re-authentication strategy (ADR 016): GLPI 12 uses its own confirmation.
    async 'GLPI 12 confirmation before managing providers'(b) {
        if (version !== '12') return 'skipped';
        glpi('set-provider', 'link_privileged=1');
        try {
            await startSso(b);
            await keycloakLogin(b, 'glpi');
            assert(await isLoggedIn(b), 'super-admin logged in by SSO');
            await b.goto(`${base}/plugins/oidcsso/front/provider.form.php?id=1`);
            assert((await b.url()).includes('/ReAuth/Prompt'), 'GLPI asks for a re-authentication');
            assert(!(await b.eval('!!document.querySelector(\'form[action*="/plugins/oidcsso/"]\')')), 'no strategy of the plugin');
        } finally {
            glpi('set-provider', 'link_privileged=0');
            glpi('unlink', 'glpi');
        }
    },
};

let failures = 0;
function assert(condition, message) {
    if (!condition) throw new Error(message);
}

for (const [name, run] of Object.entries(scenarios)) {
    if (only.length && !only.some((o) => name.includes(o))) continue;
    const b = await Browser.launch();
    try {
        const r = await run(b);
        console.log(`${r === 'skipped' ? 'SKIP' : 'PASS'}  GLPI ${version}  ${name}`);
    } catch (e) {
        failures++;
        let where = '';
        try { where = ` [at ${await b.url()}]`; } catch { /* closed */ }
        console.log(`FAIL  GLPI ${version}  ${name}: ${e.message}${where}`);
    } finally {
        await b.close();
    }
}
process.exit(failures ? 1 : 0);
