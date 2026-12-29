#!/bin/sh

EXEDIR="$(dirname "$0")"
EXEDIR="$(cd "$EXEDIR"; pwd)"
ZAPRET_BASE=${ZAPRET_BASE:-"$EXEDIR"}
UNAME=$(uname)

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
[ "$BATCH" = 1 ] || TEST=${TEST}_interactive

[ "$UNAME" != CYGWIN ] && require_root

"$PKTWS" --interpreter --lua-init=@"${ZAPRET_BASE}/lua/zapret-lib.lua" --lua-init=@"${ZAPRET_BASE}/lua/zapret-checker.lua" --lua-init="luacheck_$TEST()"
