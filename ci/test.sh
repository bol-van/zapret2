#!/bin/sh
# Run from the repository root! (FUZZ_TIME is in seconds)

cat /etc/os-release #release name
which clang #clang version (if outdated, needs to update)

# Detect distro family
# Install advanced utilities (clang must be last version)
distro_family="unknown"

if [[ -r /etc/os-release ]]; then
    ID=""
    ID_LIKE=""

    source /etc/os-release

    ids="${ID:-} ${ID_LIKE:-}"
    ids="${ids,,}"

    case "$ids" in
        *openwrt*|*lede*) distro_family="openwrt" ;;
        *debian*|*ubuntu*|*mint*|*pop*) distro_family="debian" ;;
        *arch*|*manjaro*|*endeavouros*) distro_family="arch" ;;
    esac
fi

case "$distro_family" in
    openwrt)
        if command -v apk >/dev/null 2>&1; then
            apk update
            apk add luajit libnetfilter-queue libnfnetlink libmnl zlib libcap
        elif command -v opkg >/dev/null 2>&1; then
            opkg update
            opkg install luajit libnetfilter-queue libnfnetlink libmnl zlib libcap
        else
            echo "Not found apk or opkg." >&2
            exit 1
        fi
        ;;
    debian)
        if command -v apt >/dev/null 2>&1; then
            apt update
            apt-get install -y build-essential clang libclang-rt-dev luajit libluajit-5.1-dev libnetfilter-queue-dev libnfnetlink-dev libmnl-dev zlib1g-dev libcap-dev
        else
            echo "Not found apt." >&2
            exit 1
        fi
        ;;
    arch)
        if command -v pacman >/dev/null 2>&1; then
            pacman -Sy --needed base-devel clang compiler-rt luajit libnetfilter_queue libnfnetlink libmnl zlib libcap
        else
            echo "Not found pacman." >&2
            exit 1
        fi
        ;;
    *)
        echo "Unsupported distro: $distro_family" >&2
        exit 1
        ;;
esac

set -eu
cd "$(dirname "$0")/.."
OUT=ci/out
FUZZ_TIME=${FUZZ_TIME:-60}
mkdir -p $OUT/corpus

# interface 
step() {
  num=$1 text=$2 log=$OUT/$3.log
  shift 3
  printf '[%s/5] %-45s' "$num" "$text"
  if "$@" </dev/null >"$log" 2>&1; then
    echo "OK"
  else
    echo "FAILED"
    echo
    echo "Last 20 lines of $log:"
    tail -n 20 "$log"
    exit 1
  fi
}

build() {
  # -include stdint.h : lua_posix/ext/stdio.c fails to build without it on some systems
  CFLAGS="-include stdint.h" make -C nfq2 ubsan
}

build_fuzzer() {
  DEFS="-DLUAJIT -DHAS_LUAPOSIX=0 -DHAS_LUASPAWN=0 -DHAS_LINENOISE=0"
  CC_FUZZ="clang -g -O1 -std=gnu99 -include stdint.h -Infq2 $(pkg-config --cflags luajit) $DEFS"
  # nfqws.c holds globals that other files need. rename its main() so libFuzzer can supply one
  $CC_FUZZ -fsanitize=fuzzer-no-link,address,undefined -Dmain=nfqws_main -c nfq2/nfqws.c -o $OUT/nfqws.o
  SRC=$(ls nfq2/*.c nfq2/crypto/*.c nfq2/compat/spawn.c | grep -v '/nfqws\.c$')
  $CC_FUZZ -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
    ci/fuzz_protocol.c $OUT/nfqws.o $SRC \
    $(pkg-config --libs luajit) -lz -lnetfilter_queue -lnfnetlink -lmnl -lm -lcap -o $OUT/fuzz_protocol
}

step 1 "Building the program" build build
step 2 "Running Lua tests" lua-tests \
  nfq2/nfqws2 --interpreter --lua-init=@lua/zapret-lib.lua --lua-init=@lua/zapret-tests.lua \
  --lua-init=@ci/tests-offline.lua --lua-init="test_offline()"
step 3 "Sending 20000 random packets" random-packets \
  nfq2/nfqws2 --interpreter --fuzz=20000
step 4 "Building the parser fuzzer" build-fuzzer build_fuzzer
step 5 "Fuzzing the parsers for $FUZZ_TIME seconds" fuzzer \
  $OUT/fuzz_protocol -max_total_time="$FUZZ_TIME" -max_len=4096 -artifact_prefix=$OUT/ $OUT/corpus

echo
echo "All tests passed."
grep '^Done ' $OUT/fuzzer.log | sed 's/^Done/Fuzzer did/'
echo "Full logs are in $OUT/"