#!/bin/sh
# Adds at the top of CHANGELOG.md the section of version $1 (X.Y.Z), built from the
# Conventional Commits (https://www.conventionalcommits.org/en/v1.0.0/) since the previous
# version tag (or since the first commit).
#
#   Breaking changes  "!" after the type or scope, or a "BREAKING CHANGE:" footer (its text is shown)
#   Features          feat
#   Bug fixes         fix
#   Performance       perf
#   Reverts           revert
#   Documentation     docs
#   not listed        refactor, build, ci, chore, test, style, and the release commits chore(release)
#
# A subject that does not follow the convention stops the script: nothing is written.
# Usage: scripts/changelog.sh 1.2.3
set -e

version="$1"
[ -n "$version" ] || { echo "Usage: $0 X.Y.Z" >&2; exit 1; }

file="CHANGELOG.md"
today=$(date +%F)
previous=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)

if [ -n "$previous" ]; then
    range="$previous..HEAD"
    compare="Since $previous"
else
    range="HEAD"
    compare="First release"
fi

# Web URL of the repository (GitHub) derived from the origin remote: https://host/path (without .git), SSH converted to
# HTTPS. Credentials in the remote URL (https://user:token@host/...) are removed: the links end up in the package.
base=$(git remote get-url origin 2>/dev/null | sed -e 's#^git@\([^:]*\):#https://\1/#' -e 's#^ssh://git@\([^/]*\)/#https://\1/#' \
    -e 's#^\(https\{0,1\}://\)[^/@]*@#\1#' -e 's#\.git$##' || true)

# One record per commit: full hash, short hash, subject, body (unit and record separators).
log=$(git log --no-merges --format='%H%x1f%h%x1f%s%x1f%b%x1e' $range)

entries=$(printf '%s' "$log" | awk -v base="$base" '
    BEGIN {
        RS = "\036"; FS = "\037"
        n = split("breaking feat fix perf revert docs", order, " ")
        title["breaking"] = "Breaking changes"; title["feat"] = "Features"; title["fix"] = "Bug fixes"
        title["perf"] = "Performance"; title["revert"] = "Reverts"; title["docs"] = "Documentation"
        split("refactor build ci chore test style", hidden, " ")
        for (i in hidden) skip[hidden[i]] = 1
        bad = 0
    }
    {
        sub(/^\n+/, "", $1)
        if ($1 == "") next
        full = $1; short = $2; subject = $3; body = $4
        # type, optional (scope), optional "!", ": ", description
        if (subject !~ /^[a-z]+(\([a-z0-9-]+\))?!?: [^ ]/) { invalid[++bad] = short " " subject; next }
        head = substr(subject, 1, index(subject, ": ") - 1)
        desc = substr(subject, index(subject, ": ") + 2)
        bang = (head ~ /!$/); sub(/!$/, "", head)
        scope = ""
        if (head ~ /\(/) { scope = head; sub(/^[a-z]+\(/, "", scope); sub(/\)$/, "", scope); sub(/\(.*$/, "", head) }
        type = head
        if (!(type in title) && !(type in skip)) { invalid[++bad] = short " " subject; next }
        if (type == "chore" && scope == "release") next

        link = base != "" ? " ([" short "](" base "/commit/" full "))" : " (" short ")"
        label = scope != "" ? "**" scope ":** " : ""

        # Footer "BREAKING CHANGE:" (or "BREAKING-CHANGE:"): its text up to the end of the body.
        note = ""; found = 0
        m = split(body, lines, "\n")
        for (i = 1; i <= m; i++) {
            if (!found && lines[i] ~ /^BREAKING[ -]CHANGE: /) { found = 1; note = lines[i]; sub(/^BREAKING[ -]CHANGE: /, "", note); continue }
            if (found && lines[i] != "") note = note " " lines[i]
        }
        if (bang || found) section["breaking"] = section["breaking"] "- " label (found ? note : desc) link "\n"
        if (type in title) section[type] = section[type] "- " label desc link "\n"
    }
    END {
        if (bad) {
            print "Commits not following Conventional Commits:" > "/dev/stderr"
            for (i = 1; i <= bad; i++) print "  " invalid[i] > "/dev/stderr"
            exit 1
        }
        out = ""
        for (i = 1; i <= n; i++) if (section[order[i]] != "") out = out "### " title[order[i]] "\n\n" section[order[i]] "\n"
        if (out == "") out = "No user-facing changes.\n"
        printf "%s", out
    }
')

section=$(printf '## [%s] - %s\n\n_%s._\n\n%s\n' "$version" "$today" "$compare" "$entries")

tmp=$(mktemp)
if [ -f "$file" ]; then
    # Header (everything before the first "## " section), then the new section, then the history.
    awk -v section="$section" '
        /^## / && !done { print section; print ""; done = 1 }
        { print }
        END { if (!done) { print ""; print section } }
    ' "$file" > "$tmp"
else
    printf '# Changelog\n\n%s\n' "$section" > "$tmp"
fi
mv "$tmp" "$file"
echo "CHANGELOG.md updated for version $version."
