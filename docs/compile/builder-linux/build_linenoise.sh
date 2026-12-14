#!/bin/bash

EXEDIR="$(dirname "$0")"
EXEDIR="$(cd "$EXEDIR"; pwd)"

. "$EXEDIR/common.inc"

MDIR="lua-linenoise"
ZBASE="$EXEDIR"
LNVER=${LNVER:-0.9}
ZURL=https://github.com/hoelzro/lua-linenoise/archive/refs/tags/0.9.tar.gz
ZBIN="$EXEDIR/binaries"

dl_lnoise()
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
	mv lua-linenoise-${LNVER} "$MDIR"
	)
}


check_prog curl make
dl_lnoise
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

	make clean
	make -j$nproc CC=$CC LD=$LD STRIP=$STRIP CFLAGS="-I$STAGING_DIR/include -fPIC $LCFLAGS $OPTIMIZE $CFLAGS $MINSIZE" OPT_LIB="-shared -nostdlib -fPIC $LDMINSIZE $LDFLAGS -s" linenoise.so

	cp "$ZBASE/$MDIR/linenoise.so" "$ZBIN/$ZBINTARGET"

	popd >/dev/null

	buildenv_clear
done
