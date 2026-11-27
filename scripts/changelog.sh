#!/bin/sh
# Adds at the top of CHANGELOG.md the section of version $1 (X.Y.Z), built from
# the commit messages since the previous tag (or since the first commit).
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

# Web URL of the repository (GitHub) derived from the origin remote: https://host/path (without .git), SSH converted to HTTPS.
base=$(git remote get-url origin 2>/dev/null | sed -e 's#^git@\([^:]*\):#https://\1/#' -e 's#^ssh://git@\([^/]*\)/#https://\1/#' -e 's#\.git$##' || true)

# Each commit: message + short id linking to the commit page (short id only without a remote).
if [ -n "$base" ]; then
    format="- %s ([%h]($base/commit/%H))"
else
    format="- %s (%h)"
fi
entries=$(git log --no-merges --pretty="$format" $range | grep -v '^- Changelog v' || true)
[ -n "$entries" ] || entries="- No changes."

section=$(printf '## [%s] - %s\n\n_%s._\n\n%s\n' "$version" "$today" "$compare" "$entries")

tmp=$(mktemp)
if [ -f "$file" ]; then
    # Header (everything before the first "## " section), then the new section, then the history.
    awk -v section="$section" '
        /^## / && !done { print section; print ""; done = 1 }
        { print }
        END { if (!done) { print section } }
    ' "$file" > "$tmp"
else
    printf '# Changelog\n\n%s\n' "$section" > "$tmp"
fi
mv "$tmp" "$file"
echo "CHANGELOG.md updated for version $version."
