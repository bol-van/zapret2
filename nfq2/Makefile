CC ?= cc
PKG_CONFIG ?= pkg-config
OPTIMIZE ?= -Os
MINSIZE ?= -flto=auto -ffunction-sections -fdata-sections
CFLAGS += -std=gnu99 $(OPTIMIZE) $(MINSIZE)
CFLAGS_PIC = -fPIE
CFLAGS_LINUX = -Wno-alloc-size-larger-than $(CFLAGS_PIC)
CFLAGS_SYSTEMD = -DUSE_SYSTEMD
CFLAGS_BSD = -Wno-address-of-packed-member -Wno-string-plus-int -Wno-compound-token-split-by-macro $(CFLAGS_PIC)
CFLAGS_ANDROID = -Wno-string-plus-int -Wno-compound-token-split-by-macro $(CFLAGS_PIC)
CFLAGS_CYGWIN = -Wno-address-of-packed-member -Wl,--nxcompat
CFLAGS_CYGWIN32 = -Wl,--dynamicbase
CFLAGS_CYGWIN64 = -Wl,--dynamicbase -Wl,--high-entropy-va
CFLAGS_UBSAN = -fsanitize=undefined,alignment -fno-sanitize-recover=undefined,alignment
LDFLAGS_PIE = -pie
LDFLAGS += -flto=auto -Wl,--gc-sections $(LDFLAGS_PIE)
LDFLAGS_ANDROID = -llog
LDFLAGS_CYGWIN = -Wl,--build-id=none
STRIPP=-s
LIBS =
LIBS_LINUX = -lz -lnetfilter_queue -lnfnetlink -lmnl -lm
LIBS_SYSTEMD = -lsystemd
LIBS_BSD = -lz -lm
LIBS_CYGWIN = -lz -Lwindows/windivert -Iwindows -lole32 -loleaut32 -liphlpapi -lntdll
LIBS_CYGWIN32 = -lwindivert32
LIBS_CYGWIN64 = -lwindivert64
RES_CYGWIN32 = windows/res/winws_res32.o
RES_CYGWIN64 = windows/res/winws_res64.o
SRC_FILES = *.c compat/spawn.c crypto/*.c
SRC_FILES_ANDROID = $(SRC_FILES) compat/andr/*.c

ifeq ($(LUAEXPORT),1)
 LDFLAGS_LUAEXPORT = -Wl,--dynamic-list=luaexport.txt -fvisibility=hidden
else
 CYGSTATIC = -static
 LDFLAGS_LUAEXPORT =
endif

CFLAGS_MODULES =
SRC_MODULES =
ifeq ($(MODULES),0)
 LUAPOSIX = 0
 LINENOISE = 0
endif

ifneq ($(LUAPOSIX),0)
 CFLAGS_MODULES += -Ilua_posix/include -DPACKAGE=\"luaposix\" -DVERSION=\"39\"
 SRC_MODULES += lua_posix/ext/posix.c
else
 CFLAGS_MODULES += -DHAS_LUAPOSIX=0
endif

ifneq ($(LUASPAWN),0)
 SRC_MODULES += lua_spawn/posix.c
else
 CFLAGS_MODULES += -DHAS_LUASPAWN=0
endif

ifneq ($(LINENOISE),0)
 SRC_MODULES += lua_linenoise/*.c lua_linenoise/encodings/*.c
else
 CFLAGS_MODULES += -DHAS_LINENOISE=0
endif

LUA_JIT?=1

ifeq ($(LUA_JIT),1)

LUAJIT_VER?=2.1
LUAJIT_LUA_VER?=5.1
LUA_PKG:=luajit
CFLAGS_CYGWIN32 += -msse2 -mfpmath=sse

$(info trying luajit $(LUAJIT_VER) lua $(LUAJIT_LUA_VER))

LUA_LIB_NAME=
ifeq ($(LUA_CFLAGS),)
 LUA_CFLAGS := $(shell $(PKG_CONFIG) --cflags $(LUA_PKG) 2>/dev/null)
 ifeq ($(LUA_CFLAGS),)
  LUA_CFLAGS := -I/usr/local/include/luajit-$(LUAJIT_VER) -I/usr/include/luajit-$(LUAJIT_VER)
 endif
endif
ifeq ($(LUA_LIB),)
 LUA_LIB := $(shell $(PKG_CONFIG) --libs $(LUA_PKG) 2>/dev/null)
 LUA_LIB_DIR :=

 ifeq ($(LUA_LIB),)
  ifneq ($(wildcard /usr/local/lib/libluajit-$(LUAJIT_LUA_VER).*),)
   LUA_LIB_NAME:=luajit-$(LUAJIT_LUA_VER)
   LUA_LIB_DIR:=/usr/local/lib
  else ifneq ($(wildcard /usr/lib/libluajit-$(LUAJIT_LUA_VER).*),)
   LUA_LIB_NAME:=luajit-$(LUAJIT_LUA_VER)
  endif
  ifeq ($(LUA_LIB_NAME),)
   $(info could not find luajit lib name)
   LUA_LIB:=
   LUA_CFLAGS:=
  else
   ifneq ($(LUA_LIB_DIR),)
    LUA_LIB = -L$(LUA_LIB_DIR)
   endif
   LUA_LIB += -l$(LUA_LIB_NAME)
  endif
 endif
endif

LUA_CFL := -DLUAJIT

else

LUA_CFL :=

endif



ifeq ($(LUA_LIB),)

# no success with luajit

LUA_VER?=5.5
LUA_VER_UNDOTTED:=$(shell echo $(LUA_VER) | sed 's/\.//g')

LUA_CFL :=

$(info trying lua $(LUA_VER))

OSNAME := $(shell uname)
ifeq ($(OSNAME),FreeBSD)
 LUA_PKG:=lua-$(LUA_VER)
else
 LUA_PKG:=lua$(LUA_VER_UNDOTTED)
endif

ifeq ($(LUA_CFLAGS),)
 LUA_CFLAGS := $(shell $(PKG_CONFIG) --cflags $(LUA_PKG) 2>/dev/null)
 ifeq ($(LUA_CFLAGS),)
  LUA_CFLAGS := -I/usr/local/include/lua$(LUA_VER) -I/usr/local/include/lua-$(LUA_VER) -I/usr/include/lua$(LUA_VER) -I/usr/include/lua-$(LUA_VER) -I/usr/local/include/lua -I/usr/local/include
 endif
endif
ifeq ($(LUA_LIB),)
 LUA_LIB := $(shell $(PKG_CONFIG) --libs $(LUA_PKG) 2>/dev/null)
 LUA_LIB_DIR :=
 ifeq ($(LUA_LIB),)
  ifneq ($(wildcard /usr/local/lib/liblua-$(LUA_VER).*),)
   LUA_LIB_NAME:=lua-$(LUA_VER)
   LUA_LIB_DIR:=/usr/local/lib
  else ifneq ($(wildcard /usr/local/lib/liblua$(LUA_VER).*),)
   LUA_LIB_NAME:=lua$(LUA_VER)
   LUA_LIB_DIR:=/usr/local/lib
  else ifneq ($(wildcard /usr/local/lib/liblua.*),)
   LUA_LIB_NAME:=lua
   LUA_LIB_DIR:=/usr/local/lib
  else ifneq ($(wildcard /usr/lib/liblua-$(LUA_VER).*),)
   LUA_LIB_NAME:=lua-$(LUA_VER)
  else ifneq ($(wildcard /usr/lib/liblua$(LUA_VER).*),)
   LUA_LIB_NAME:=lua$(LUA_VER)
  else ifneq ($(wildcard /usr/lib/liblua.*),)
   LUA_LIB_NAME:=lua
  endif
  ifeq ($(LUA_LIB_NAME),)
   $(error could not find lua lib name)
  endif
  ifneq ($(LUA_LIB_DIR),)
   LUA_LIB = -L$(LUA_LIB_DIR)
  endif
  LUA_LIB += -l$(LUA_LIB_NAME)
 endif
endif

endif


LUA_CFL += $(LUA_CFLAGS)


all: nfqws2

nfqws2: $(SRC_FILES)
	$(CC) $(STRIPP) $(CFLAGS) $(CFLAGS_MODULES) $(LUA_CFL) $(CFLAGS_LINUX) -o nfqws2 $(SRC_FILES) $(SRC_MODULES) $(LIBS) $(LUA_LIB) $(LIBS_LINUX) $(LDFLAGS) $(LDFLAGS_LUAEXPORT)

ubsan: $(SRC_FILES)
	$(CC) $(CFLAGS_UBSAN) $(CFLAGS) $(CFLAGS_MODULES) $(LUA_CFL) $(CFLAGS_LINUX) -o nfqws2 $(SRC_FILES) $(SRC_MODULES) $(LIBS) $(LUA_LIB) $(LIBS_LINUX) $(LDFLAGS) $(LDFLAGS_LUAEXPORT)

systemd: $(SRC_FILES)
	$(CC) $(STRIPP) $(CFLAGS) $(CFLAGS_MODULES) $(LUA_CFL) $(CFLAGS_LINUX) $(CFLAGS_SYSTEMD) -o nfqws2 $(SRC_FILES) $(SRC_MODULES) $(LIBS) $(LUA_LIB) $(LIBS_LINUX) $(LIBS_SYSTEMD) $(LDFLAGS) $(LDFLAGS_LUAEXPORT)

android: $(SRC_FILES_ANDROID)
	$(CC) $(STRIPP) $(CFLAGS) $(CFLAGS_MODULES) $(LUA_CFL) $(CFLAGS_ANDROID) -o nfqws2 $(SRC_FILES_ANDROID) $(SRC_MODULES) $(LIBS) $(LUA_LIB) $(LIBS_LINUX) $(LDFLAGS) $(LDFLAGS_ANDROID) $(LDFLAGS_LUAEXPORT)

bsd: $(SRC_FILES)
	$(CC) $(STRIPP) $(CFLAGS) $(CFLAGS_MODULES) $(LUA_CFL) $(CFLAGS_BSD) -o dvtws2 $(SRC_FILES) $(SRC_MODULES) $(LIBS) $(LUA_LIB) $(LIBS_BSD) $(LDFLAGS) $(LDFLAGS_LUAEXPORT)

cygwin64:
	$(CC) $(STRIPP) $(CFLAGS) $(CFLAGS_MODULES) $(LUA_CFL) $(CFLAGS_CYGWIN) $(CYGSTATIC) $(CFLAGS_CYGWIN64) -o winws2 $(SRC_FILES) $(SRC_MODULES) $(RES_CYGWIN64) $(LIBS) $(LUA_LIB) $(LIBS_CYGWIN) $(LIBS_CYGWIN64) $(LDFLAGS) $(LDFLAGS_CYGWIN)
cygwin32:
	$(CC) $(STRIPP) $(CFLAGS) $(CFLAGS_MODULES) $(LUA_CFL) $(CFLAGS_CYGWIN) $(CYGSTATIC) $(CFLAGS_CYGWIN32) -o winws2 $(SRC_FILES) $(SRC_MODULES) $(RES_CYGWIN32) $(LIBS) $(LUA_LIB) $(LIBS_CYGWIN) $(LIBS_CYGWIN32) $(LDFLAGS) $(LDFLAGS_CYGWIN)
cygwin: cygwin64

clean:
	rm -f nfqws2 dvtws2 winws2.exe
