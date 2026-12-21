#!/bin/sh
# The source links of the Alpine packages in a cdsbx packages.txt: for each origin and aports commit, its recipe
# (APKBUILD), the upstream sources it builds from (and Alpine's copies of them, where its distfiles mirror has one) and
# the patches and files that the recipe adds. notices.sh runs it in an Alpine root with abuild and git, like
# backend/third-party.sh for the system disk.
set -eu
packages=$1
alpine=$(cut -d. -f1,2 /etc/alpine-release)
aports=https://github.com/alpinelinux/aports
distfiles=https://distfiles.alpinelinux.org/distfiles/v$alpine
rows() { grep -v '^#' "$packages" | tail -n +2; }
entry() { printf '\n%s\n' "$1"; }
link() { printf '  %-8s  %s\n' "$1" "$2"; }

# The files an APKBUILD builds from, one per line: its "source" variable as abuild reads it on this architecture.
recipe_sources() {
  (
    set +eu
    cd "$1"
    startdir=$1
    srcdir=$1/src
    pkgdir=$1/pkg
    . /usr/share/abuild/functions.sh
    [ -n "$CARCH" ] || { echo "abuild did not set CARCH" >&2; exit 1; }
    . ./APKBUILD > /dev/null
    for s in $source; do echo "$s"; done
  )
}

work=$(mktemp -d)
git init -q "$work/aports"
git -C "$work/aports" remote add origin "$aports.git"
pairs=$(rows | awk -F'\t' '{ print $3, $4 }' | sort -u)
# shellcheck disable=SC2046
git -C "$work/aports" fetch -q --depth 1 --filter=blob:none origin $(echo "$pairs" | awk '{ print $2 }' | sort -u)
echo
echo "== Alpine Linux $alpine packages in the cdsbx guest images"
echo
echo "Each is built by its recipe (APKBUILD) in Alpine's aports repository, https://gitlab.alpinelinux.org/alpine/aports, at the commit shown; the links use its GitHub mirror. \"upstream\" is a source archive of the project, \"mirror\" Alpine's copy of it, and \"alpine\" a patch or file that the recipe adds."
echo "$pairs" | while read -r origin commit; do
  version=$(rows | awk -F'\t' -v o="$origin" -v c="$commit" '$3 == o && $4 == c { print $2; exit }')
  names=$(rows | awk -F'\t' -v o="$origin" -v c="$commit" '$3 == o && $4 == c { print $1 }' | paste -sd, - | sed 's/,/, /g')
  licenses=$(rows | awk -F'\t' -v o="$origin" -v c="$commit" '$3 == o && $4 == c { print $5 }' | sort -u | paste -sd';' - | sed 's/;/; /g')
  repo=""
  for r in main community; do
    if git -C "$work/aports" cat-file -e "$commit:$r/$origin/APKBUILD" 2>/dev/null; then repo=$r; break; fi
  done
  [ -n "$repo" ] || { echo "aports $commit has no APKBUILD for $origin" >&2; exit 1; }
  mkdir -p "$work/recipe/$origin-$commit"
  git -C "$work/aports" show "$commit:$repo/$origin/APKBUILD" > "$work/recipe/$origin-$commit/APKBUILD"
  entry "$origin $version ($licenses): $names"
  link recipe "$aports/tree/$commit/$repo/$origin"
  recipe_sources "$work/recipe/$origin-$commit" | while read -r s; do
    uri=${s#*::}
    case $uri in
      http://*|https://*|ftp://*)
        link upstream "$uri"
        case $s in *::*) file=${s%%::*} ;; *) file=${uri##*/} ;; esac
        if wget -q --spider "$distfiles/$file" 2>/dev/null; then link mirror "$distfiles/$file"; fi
        ;;
      *) link alpine "https://raw.githubusercontent.com/alpinelinux/aports/$commit/$repo/$origin/$uri" ;;
    esac
  done
done
rm -rf "$work"
