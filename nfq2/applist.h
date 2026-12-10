#pragma once

#include "nfqws.h"

#if HAS_APPLIST == 1

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pools.h"

typedef struct winapp_applist
{
	char *str;
	struct str_pool *items;
	UT_hash_handle hh;
} winapp_applist;
struct winapp_applist *winapp_applist_search(struct winapp_applist *applists, const char *name);
void winapp_applists_destroy(struct winapp_applist **applists);
bool winapp_applist_add(struct winapp_applist **applists, const char *name);

struct winapp_appfilter {
	const winapp_applist *applist;
	LIST_ENTRY(winapp_appfilter) next;
};
LIST_HEAD(winapp_appfilter_head, winapp_appfilter);
struct winapp_appfilter *winapp_appfilter_add(struct winapp_appfilter_head *head, const winapp_applist *applist);
struct winapp_appfilter *winapp_appfilter_add_checked(struct winapp_appfilter_head *head, const winapp_applist *applist);
bool winapp_appfilter_copy(struct winapp_appfilter_head *to, const struct winapp_appfilter_head *from);
void winapp_appfilter_destroy(struct winapp_appfilter_head *head);

// network byte order !
char *winapp_process_for_conn(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port);
void winapp_cleanup(void);

#endif
