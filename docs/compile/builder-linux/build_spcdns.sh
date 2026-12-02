#!/bin/bash

EXEDIR="$(dirname "$0")"
EXEDIR="$(cd "$EXEDIR"; pwd)"

. "$EXEDIR/common.inc"

MDIR="SPCDNS"
ZBASE="$EXEDIR"
SPCVER=${SPCVER:-2.1.3}
ZURL=https://github.com/spc476/SPCDNS/archive/refs/tags/v${SPCVER}.tar.gz
ZBIN="$EXEDIR/binaries"

dl_spcdns()
{
	if [ -d "$ZBASE/$MDIR" ]; then
		dir_is_not_empty "$ZBASE/$MDIR" && {
			echo "SPCDNS dir is not empty. if you want to redownload - delete it."
			return
		}
		rmdir "$ZBASE/$MDIR"
	fi
	(
	cd "$ZBASE"
	curl $CURL_OPT -Lo - "$ZURL" | tar -zx
	mv SPCDNS-${SPCVER} SPCDNS
	)
}


check_prog curl make
dl_spcdns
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

	pushd $ZBASE/$MDIR

	make clean
	make -j$nproc CC=$CC LD=$LD STRIP=$STRIP CFLAGS="-I$STAGING_DIR/include $CFLAGS_PIC $LCFLAGS $OPTIMIZE $CFLAGS $MINSIZE" LDSHARE="-shared -nostdlib -L$STAGING_DIR/lib $LDMINSIZE $LDFLAGS" src/dns.so

	SO="$ZBASE/$MDIR/src/dns.so"
	$STRIP "$SO"
	[ -d "$ZBIN/$ZBINTARGET" ] || mkdir "$ZBIN/$ZBINTARGET"
	cp "$SO" "$ZBIN/$ZBINTARGET/org_conman_dns.so"

	popd

	buildenv_clear
done
