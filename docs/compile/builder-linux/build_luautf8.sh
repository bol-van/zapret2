#!/bin/bash

EXEDIR="$(dirname "$0")"
EXEDIR="$(cd "$EXEDIR"; pwd)"

. "$EXEDIR/common.inc"

MDIR="luautf8"
ZBASE="$EXEDIR"
UTFVER=${UTFVER:-0.3.0}
ZURL=https://github.com/starwing/luautf8/archive/refs/tags/${UTFVER}.tar.gz
ZBIN="$EXEDIR/binaries"

dl_luautf()
{
	if [ -d "$ZBASE/$MDIR" ]; then
		dir_is_not_empty "$ZBASE/$MDIR" && {
			echo "$MDIR dir is not empty. if you want to redownload - delete it."
			return
		}
		rmdir "$ZBASE/$MDIR"
	fi
	(
	cd "$ZBASE"
	curl $CURL_OPT -Lo - "$ZURL" | tar -zx
	mv luautf8-${UTFVER} $MDIR
	)
}


check_prog curl make
dl_luautf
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

	pushd "$ZBASE/$MDIR" >/dev/null

	echo compiling utf8 for $TARGET
	$CC -I$STAGING_DIR/include $LCFLAGS $OPTIMIZE $CFLAGS $MINSIZE -fPIC -shared -nostdlib -L$STAGING_DIR/lib $LDMINSIZE $LDFLAGS *.c -s -o lua-utf8.so
	mkdir -p "$ZBIN/$ZBINTARGET"
	cp lua-utf8.so "$ZBIN/$ZBINTARGET"

	popd >/dev/null

	buildenv_clear
done
