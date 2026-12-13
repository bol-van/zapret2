CC ?= cc
PKG_CONFIG ?= pkg-config
LUA_PKG ?= luajit
LUA_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags $(LUA_PKG))
LUA_LIB ?= $(shell $(PKG_CONFIG) --libs $(LUA_PKG))
CFLAGS ?= -Os -Wall -Wextra
PYTHON ?= python3

tlsretry: tlsretry.c hello.c hello.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=gnu99 $(LUA_CFLAGS) tlsretry.c hello.c $(LDFLAGS) $(LUA_LIB) -o $@

check: tlsretry
	$(PYTHON) test.py

clean:
	$(RM) tlsretry

.PHONY: check clean
