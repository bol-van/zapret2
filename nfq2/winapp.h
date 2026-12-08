#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool winapp_add_applist(const char *spec);
bool winapp_applist_exists(const char *name);
bool winapp_process_in_list(const char *list_name, const char *process_name);
bool winapp_flow_start(void);
void winapp_flow_stop(void);
void winapp_cleanup(void);
const char *winapp_process_for_conn(uint8_t l3proto, uint8_t l4proto,
	const void *local_addr, const void *remote_addr, uint16_t local_port, uint16_t remote_port);
