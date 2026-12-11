#pragma once

#include "nfqws.h"

#if HAS_APPLIST == 1

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pools.h"

typedef struct applist
{
	char *str;
	struct str_pool *items;
	UT_hash_handle hh;
} applist;
struct applist *applist_search(struct applist *applists, const char *name);
void applist_destroy(struct applist **applists);
bool applist_add(struct applist **applists, const char *name);

typedef struct appfilter {
	const applist *applist;
	LIST_ENTRY(appfilter) next;
} appfilter;
LIST_HEAD(appfilter_head, appfilter);
struct appfilter *appfilter_add(struct appfilter_head *head, const applist *applist);
struct appfilter *appfilter_add_checked(struct appfilter_head *head, const applist *applist);
bool appfilter_copy(struct appfilter_head *to, const struct appfilter_head *from);
void appfilter_destroy(struct appfilter_head *head);

// network byte order !
char *app_process_for_conn(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port);
void app_cleanup(void);

#endif
