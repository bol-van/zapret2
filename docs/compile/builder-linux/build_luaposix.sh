#!/bin/bash

EXEDIR="$(dirname "$0")"
EXEDIR="$(cd "$EXEDIR"; pwd)"

. "$EXEDIR/common.inc"

MDIR="luaposix"
ZBASE="$EXEDIR"
URLBASE="https://github.com/luaposix/luaposix"
ZBIN="$EXEDIR/binaries"

dl_spcdns()
{
	if [ -d "$ZBASE/$MDIR" ]; then
		dir_is_not_empty "$ZBASE/$MDIR" && {
			echo "$MDIR dir is not empty. if you want to redownload - delete it."
			if [ ! -f "$ZBASE/$MDIR/_ver" ] || ! read ZVER <"$ZBASE/$MDIR/_ver" || [ -z "$ZVER" ]; then
				echo "cached version unavailable. delete $ZBASE/$MDIR and restart"
				return 1
			fi
			echo "current luaposix version is $ZVER"
			return 0
		}
		rmdir "$ZBASE/$MDIR"
	fi
	ZTAG=$(curl -fLo /dev/null -w '%{url_effective}' "$URLBASE/releases/latest" | xargs basename)
	[ -n "ZTAG" ] || {
		echo "could not get the latest version number"
		return 1
	}
	ZVER="${ZTAG#v}"
	(
	cd "$ZBASE"
	ZURL="$URLBASE/archive/refs/tags/${ZTAG}.tar.gz"
	curl $CURL_OPT -fLo - "$ZURL" | tar -zx || return 1
	mv luaposix-${ZVER} $MDIR
	echo $ZVER >luaposix/_ver
	)
	return 0
}


check_prog curl make
dl_spcdns || exit 1
check_toolchains
ask_target

[ -d "$ZBIN" ] || mkdir -p "$ZBIN"

CFLAGS_BASE="$CFLAGS"
DYNAMIC=1
for t in $TGT; do
	CFLAGS="$CFLAGS_BASE"
	buildenv $t

	translate_target $t || {
		echo COULD NOT TRANSLATE TARGET $t TO BIN DIR
		continue
	}

	pushd "$ZBASE/$MDIR/ext/posix" >/dev/null

	rm -f *.so

	for f in *.c sys/*.c; do
		echo building $f for $TARGET
		cc -D_GNU_SOURCE -DPACKAGE='"luaposix"' -DVERSION="\"$ZVER\"" -I../include -fPIC $LCFLAGS $OPTIMIZE $CFLAGS $MINSIZE $f $LDMINSIZE $LDFLAGS -shared -nostdlib -o ${f%.*}.so -s &
	done
	wait

	mkdir -p "$ZBIN/$ZBINTARGET/posix/sys"
	cp -f *.so "$ZBIN/$ZBINTARGET/posix"
	cp -f sys/*.so "$ZBIN/$ZBINTARGET/posix/sys"
	echo

	popd >/dev/null

	buildenv_clear
done
