/**
 * OIDC SSO plugin for GLPI: provider form (tag inputs, copy buttons, discovery test).
 *
 * Loaded by the form template, possibly more than once on the same page (forms loaded through
 * AJAX): the delegated listeners are bound once, the tag inputs are set up at each load.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Olivier LIN-SI-CHENG
 */
(function () {
    'use strict';

    // Same rules as the server-side checks: an invalid name is not offered.
    const TAG_PATTERNS = {
        scope: /^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]+$/,
        claim: /^[A-Za-z0-9_.:\/-]+$/,
    };

    const setUpTagInputs = function () {
        if (!window.jQuery || !window.jQuery.fn.select2) {
            return;
        }
        window.jQuery('select[data-oidcsso-tags]').not('.select2-hidden-accessible').each(function () {
            const field = window.jQuery(this);
            const valid = TAG_PATTERNS[field.data('oidcsso-tags')];
            field.select2({
                width: '100%',
                tags: true,
                closeOnSelect: false,
                tokenSeparators: [',', ';', ' '],
                placeholder: field.data('placeholder'),
                createTag: function (params) {
                    const term = params.term.trim();
                    return valid.test(term) ? {id: term, text: term} : null;
                },
            });
        });
    };

    const copy = function (button) {
        const input = document.getElementById(button.dataset.oidcssoCopy);
        const label = button.querySelector('span');
        if (input === null || label === null || button.dataset.oidcssoBusy) {
            return;
        }
        const done = function () {
            const previous = label.textContent;
            button.dataset.oidcssoBusy = '1';
            label.textContent = button.dataset.oidcssoCopied;
            window.setTimeout(function () {
                label.textContent = previous;
                delete button.dataset.oidcssoBusy;
            }, 1500);
        };
        // The clipboard API is only available in secure contexts (HTTPS).
        const fallback = function () {
            input.select();
            if (document.execCommand('copy')) {
                done();
            }
        };
        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(input.value).then(done, fallback);
        } else {
            fallback();
        }
    };

    const testDiscovery = function (button) {
        const result = button.parentElement.querySelector('[data-oidcsso-discovery-result]');
        const data = {};
        // GLPI 11 reads the token from the header that its own scripts add to AJAX requests;
        // the value given by the server is sent as well. Empty on GLPI 12.
        if (button.dataset.oidcssoCsrf) {
            data._glpi_csrf_token = button.dataset.oidcssoCsrf;
        }
        button.disabled = true;
        result.textContent = result.dataset.oidcssoPending;

        const fail = function () {
            const alert = document.createElement('div');
            alert.className = 'alert alert-danger';
            alert.textContent = result.dataset.oidcssoError;
            result.replaceChildren(alert);
        };

        window.jQuery.ajax({
            url: button.dataset.oidcssoDiscovery,
            method: 'POST',
            data: data,
            dataType: 'html',
        }).then(function (html, status, xhr) {
            // Only the fragment of the plugin is inserted, never a whole page (expired session).
            if (xhr.status !== 200 || /<(!doctype|html|body)[\s>]/i.test(html)) {
                fail();
                return;
            }
            // HTML rendered by the plugin template, where every value is escaped.
            result.innerHTML = html;
        }, fail).always(function () {
            button.disabled = false;
        });
    };

    if (!window.oidcssoProviderForm) {
        window.oidcssoProviderForm = true;

        document.addEventListener('click', function (event) {
            if (!(event.target instanceof Element)) {
                return;
            }
            const copyButton = event.target.closest('[data-oidcsso-copy]');
            if (copyButton !== null) {
                copy(copyButton);
                return;
            }
            const testButton = event.target.closest('[data-oidcsso-discovery]');
            if (testButton !== null) {
                testDiscovery(testButton);
            }
        });

        // Provider deletion without a confirmation prompt: removes the confirm() of the standard
        // GLPI button. Capture phase, so that it runs just before the "onclick" of the button.
        document.addEventListener('click', function (event) {
            const button = event.target instanceof Element ? event.target.closest('button[name="purge"]') : null;
            if (button !== null && button.form && button.form.querySelector('[name="rule_claims_submitted"]')) {
                button.removeAttribute('onclick');
            }
        }, true);
    }

    setUpTagInputs();
})();
