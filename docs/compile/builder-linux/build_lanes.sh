#!/bin/bash

EXEDIR="$(dirname "$0")"
EXEDIR="$(cd "$EXEDIR"; pwd)"

. "$EXEDIR/common.inc"

MDIR="lanes"
ZBASE="$EXEDIR"
LANESVER=${LANESVER:-4.0.0}
ZURL=https://github.com/LuaLanes/lanes/archive/refs/tags/v${LANESVER}.tar.gz
ZBIN="$EXEDIR/binaries"

patch_lanes()
{
	echo patching...
	# we compile luajit without FFI
	sed -i '/{ LUA_FFILIBNAME, luaopen_ffi },/d' src/state.cpp

	cat << 'EOF' > lanes.map
{
    global:
        luaopen_*;
    local:
        *;
};
EOF
}

dl_lanes()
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
	mv lanes-${LANESVER} $MDIR
	cd $MDIR
	patch_lanes
	)
}


check_prog curl make
dl_lanes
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
	make -j$nproc CC="$CXX -std=c++20" LD=$LD STRIP=$STRIP CFLAGS="-fPIC -I$STAGING_DIR/include $LCFLAGS $OPTIMIZE $CFLAGS $MINSIZE" LUA_LIBS="-s -shared $LDMINSIZE -fPIC -Wl,--version-script=../lanes.map" LUA_FLAGS=

	[ -d "$ZBIN/$ZBINTARGET" ] || mkdir "$ZBIN/$ZBINTARGET"
	cp "$ZBASE/$MDIR/src/lanes_core.so" "$ZBASE/$MDIR/src/lanes.lua" "$ZBIN/$ZBINTARGET"

	popd >/dev/null

	buildenv_clear
done
