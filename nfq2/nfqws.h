#pragma once

#include <signal.h>

#if defined(__linux__) && !defined(HAS_FILTER_SSID)
#define HAS_FILTER_SSID 1
#endif

#if (defined(__CYGWIN__) || defined(__linux__)) && !defined(HAS_APPLIST)
#define HAS_APPLIST 1
#endif

#ifndef HAS_LUAPOSIX
#define HAS_LUAPOSIX 1
#endif

#ifndef HAS_LUASPAWN
#define HAS_LUASPAWN 1
#endif

#ifndef HAS_LINENOISE
#define HAS_LINENOISE 1
#endif

extern volatile sig_atomic_t bQuit;
int main(int argc, char *argv[]);

// when something changes that can break LUA compatibility this version should be increased
#define LUA_COMPAT_VER	6
