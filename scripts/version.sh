#!/bin/sh
# Déduit la version du plugin à partir des tags git (préfixe « v » retiré).
#   tag v1.2.3 sur HEAD       -> 1.2.3
#   3 commits après v1.2.3    -> 1.2.3-3
#   aucun tag                 -> dev
#   hors dépôt git            -> dev
raw=$(git describe --tags --long --always 2>/dev/null) || raw=""
raw=${raw#v}
case "$raw" in
    "")
        echo "dev" ;;
    [0-9]*-0-g*)
        echo "${raw%-0-g*}" ;;
    [0-9]*.[0-9]*-[0-9]*-g*)
        echo "${raw%-g*}" ;;
    *)
        echo "dev" ;;
esac
