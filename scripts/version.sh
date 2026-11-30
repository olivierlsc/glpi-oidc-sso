#!/bin/sh
# Derives the plugin version from git tags ("v" prefix removed).
#   tag v1.2.3 on HEAD        -> 1.2.3
#   3 commits after v1.2.3    -> 1.2.3-3
#   no tag                    -> dev
#   outside a git repository  -> dev
# Release tags only: the moving "main-latest" tag of the CI is not a version.
raw=$(git describe --tags --long --always --match 'v[0-9]*' 2>/dev/null) || raw=""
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
