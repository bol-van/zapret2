#!/bin/sh

EXEDIR="$(dirname "$0")"
EXEDIR="$(cd "$EXEDIR"; pwd)"
ZAPRET_BASE=${ZAPRET_BASE:-"$EXEDIR"}
UNAME=$(uname)
LUADIR="$ZAPRET_BASE/lua"
CHECKER_DIR="$LUADIR/checker"

. "$ZAPRET_BASE/common/base.sh"
. "$ZAPRET_BASE/common/elevate.sh"

case "$UNAME" in
	Linux)
		PKTWS="${ZAPRET_BASE}/nfq2/nfqws2"
		;;
	FreeBSD)
		PKTWS="${ZAPRET_BASE}/nfq2/dvtws2"
		;;
	CYGWIN*)
		UNAME=CYGWIN
		PKTWS="${ZAPRET_BASE}/nfq2/winws2"
		;;
	*)
		echo $UNAME not supported
		exit 5
esac

TEST=${TEST:-standard}
FUNC=${FUNC:-interactive}
[ "$BATCH" = 1 ] && FUNC=batch  # blockcheck2 compat, use FUNC instead

[ "$UNAME" != CYGWIN ] && require_root

"$PKTWS" --interpreter --lua-init=@"$LUADIR/zapret-lib.lua" --lua-init=@"$LUADIR/zapret-checker.lua" --lua-init="luacheck('$CHECKER_DIR/$TEST.lua','$FUNC')"
