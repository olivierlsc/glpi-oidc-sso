#!/bin/sh
# Ajoute en tête de CHANGELOG.md la section de la version $1 (X.Y.Z), construite
# à partir des messages de commit depuis le tag précédent (ou depuis l'origine).
# Usage : scripts/changelog.sh 1.2.3
set -e

version="$1"
[ -n "$version" ] || { echo "Usage : $0 X.Y.Z" >&2; exit 1; }

file="CHANGELOG.md"
today=$(date +%F)
previous=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)

if [ -n "$previous" ]; then
    range="$previous..HEAD"
    compare="Depuis $previous"
else
    range="HEAD"
    compare="Première version"
fi

# URL web du dépôt (GitHub) déduite du remote origin : https://hôte/chemin (sans .git), SSH converti en HTTPS.
base=$(git remote get-url origin 2>/dev/null | sed -e 's#^git@\([^:]*\):#https://\1/#' -e 's#^ssh://git@\([^/]*\)/#https://\1/#' -e 's#\.git$##' || true)

# Chaque commit : message + short id cliquable vers la page du commit (short id seul sans remote).
if [ -n "$base" ]; then
    format="- %s ([%h]($base/commit/%H))"
else
    format="- %s (%h)"
fi
entries=$(git log --no-merges --pretty="$format" $range | grep -v '^- Changelog v' || true)
[ -n "$entries" ] || entries="- Aucun changement."

section=$(printf '## [%s] - %s\n\n_%s._\n\n%s\n' "$version" "$today" "$compare" "$entries")

tmp=$(mktemp)
if [ -f "$file" ]; then
    # En-tête = tout ce qui précède la première section « ## », puis la nouvelle section, puis l'historique.
    awk -v section="$section" '
        /^## / && !done { print section; print ""; done = 1 }
        { print }
        END { if (!done) { print section } }
    ' "$file" > "$tmp"
else
    printf '# Changelog\n\n%s\n' "$section" > "$tmp"
fi
mv "$tmp" "$file"
echo "CHANGELOG.md mis à jour pour la version $version."
