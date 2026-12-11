#pragma once

#include "nfqws.h"

#if HAS_APPLIST == 1

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pools.h"

struct applist
{
	char *str;
	struct str_pool *items;
	LIST_ENTRY(applist) next;
};
LIST_HEAD(applist_head, applist);
struct applist *applist_search(struct applist_head *head, const char *name);
void applist_destroy(struct applist_head *head);
bool applist_add_spec(struct applist_head *head, const char *spec);

struct appfilter
{
	const struct applist *applist;
	LIST_ENTRY(appfilter) next;
};
LIST_HEAD(appfilter_head, appfilter);
struct appfilter *appfilter_add(struct appfilter_head *head, const struct applist *applist);
struct appfilter *appfilter_add_checked(struct appfilter_head *head, const struct applist *applist);
bool appfilter_copy(struct appfilter_head *to, const struct appfilter_head *from);
void appfilter_destroy(struct appfilter_head *head);

// network byte order !
char *app_process_for_conn(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port);
void app_cleanup(void);

#endif
