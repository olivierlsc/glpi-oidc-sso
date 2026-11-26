#!/usr/bin/env python3
"""Outils d'internationalisation du plugin (sans dépendance à gettext).

  scripts/locales.py extract   génère plugin/locales/oidcsso.pot à partir des sources (PHP et Twig)
  scripts/locales.py compile   compile plugin/locales/*.po en .mo (format lu par GLPI)
  scripts/locales.py check     vérifie que chaque .po contient toutes les chaînes du .pot (code retour 1 sinon)

Les chaînes sont les appels __(), __s() et _n() du domaine « oidcsso ».
"""
import ast
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugin"
LOCALES = PLUGIN / "locales"
DOMAIN = "oidcsso"
POT = LOCALES / f"{DOMAIN}.pot"

STR = r"'((?:[^'\\]|\\.)*)'"
RE_SIMPLE = re.compile(r"\b__s?\(\s*" + STR + r"\s*,\s*'" + DOMAIN + r"'\s*\)")
RE_PLURAL = re.compile(r"\b_n\(\s*" + STR + r"\s*,\s*" + STR + r"\s*,[^,()]+,\s*'" + DOMAIN + r"'\s*\)")


def unq(s):
    """Déséchappe une chaîne PHP/Twig entre apostrophes."""
    return s.replace("\\'", "'").replace("\\\\", "\\")


def esc(s):
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def sources():
    for ext in ("*.php", "*.twig"):
        for f in sorted(PLUGIN.rglob(ext)):
            yield f


def extract():
    entries = {}  # (msgid, plural) -> [références]
    for f in sources():
        text = f.read_text(encoding="utf-8")
        for rx, plural in ((RE_SIMPLE, False), (RE_PLURAL, True)):
            for m in rx.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                key = (unq(m.group(1)), unq(m.group(2)) if plural else None)
                entries.setdefault(key, []).append(f"{f.relative_to(ROOT)}:{line}")
    out = [
        f'# Chaînes du plugin {DOMAIN} (généré par scripts/locales.py extract)',
        'msgid ""',
        'msgstr ""',
        '"Project-Id-Version: oidcsso\\n"',
        '"MIME-Version: 1.0\\n"',
        '"Content-Type: text/plain; charset=UTF-8\\n"',
        '"Content-Transfer-Encoding: 8bit\\n"',
        '',
    ]
    for (msgid, plural), refs in sorted(entries.items()):
        out.append("#: " + " ".join(refs))
        if "%s" in msgid:
            out.append("#, php-format")
        out.append(f'msgid "{esc(msgid)}"')
        if plural:
            out.append(f'msgid_plural "{esc(plural)}"')
            out.append('msgstr[0] ""')
            out.append('msgstr[1] ""')
        else:
            out.append('msgstr ""')
        out.append("")
    POT.write_text("\n".join(out), encoding="utf-8")
    print(f"{POT.relative_to(ROOT)} : {len(entries)} chaînes")


def parse_po(path):
    """Retourne {(msgid, plural|None): [traductions]} et l'en-tête (dict)."""
    entries, cur, field = {}, {}, None

    def flush():
        nonlocal cur
        if "msgid" in cur:
            key = (cur["msgid"], cur.get("msgid_plural"))
            if "msgstr" in cur:
                entries[key] = [cur["msgstr"]]
            else:
                n = max(cur["plurals"]) + 1 if cur.get("plurals") else 0
                entries[key] = [cur["plurals"].get(i, "") for i in range(n)]
        cur = {}

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            if not line:
                flush()
                field = None
            continue
        m = re.match(r"(msgid_plural|msgid|msgstr\[(\d+)\]|msgstr)\s+(\".*\")$", line)
        if m:
            name, idx, val = m.group(1), m.group(2), ast.literal_eval(m.group(3))
            if name == "msgid" and "msgid" in cur:
                flush()
            if idx is not None:
                cur.setdefault("plurals", {})[int(idx)] = val
                field = ("plurals", int(idx))
            else:
                key = name
                cur[key] = val
                field = key
        elif line.startswith('"'):
            val = ast.literal_eval(line)
            if isinstance(field, tuple):
                cur["plurals"][field[1]] += val
            else:
                cur[field] += val
    flush()
    return entries


def compile_mo():
    for po in sorted(LOCALES.glob("*.po")):
        entries = parse_po(po)
        messages = {}
        for (msgid, plural), strs in entries.items():
            if not any(strs):
                continue  # non traduit : GLPI retombe sur le msgid
            if plural is not None:
                messages[msgid + "\0" + plural] = "\0".join(strs)
            else:
                messages[msgid] = strs[0]
        keys = sorted(messages, key=lambda k: k.encode("utf-8"))
        ids = strs = b""
        offsets = []
        for k in keys:
            kb, vb = k.encode("utf-8"), messages[k].encode("utf-8")
            offsets.append((len(ids), len(kb), len(strs), len(vb)))
            ids += kb + b"\0"
            strs += vb + b"\0"
        n = len(keys)
        keystart = 7 * 4 + 16 * n
        valuestart = keystart + len(ids)
        table = b""
        for o1, l1, o2, l2 in offsets:
            table += struct.pack("<II", l1, o1 + keystart)
        for o1, l1, o2, l2 in offsets:
            table += struct.pack("<II", l2, o2 + valuestart)
        data = struct.pack("<Iiiiiii", 0x950412DE, 0, n, 7 * 4, 7 * 4 + 8 * n, 0, 0) + table + ids + strs
        mo = po.with_suffix(".mo")
        mo.write_bytes(data)
        print(f"{mo.relative_to(ROOT)} : {n} messages")


def check():
    pot = parse_po(POT)
    missing = False
    for po in sorted(LOCALES.glob("*.po")):
        entries = parse_po(po)
        for key in pot:
            if key[0] and (key not in entries or not any(entries[key])):
                print(f"{po.name} : non traduit : {key[0]!r}")
                missing = True
    return 1 if missing else 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "extract":
        extract()
    elif cmd == "compile":
        compile_mo()
    elif cmd == "check":
        sys.exit(check())
    else:
        print(__doc__)
        sys.exit(2)
