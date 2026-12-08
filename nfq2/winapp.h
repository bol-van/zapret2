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
const char *winapp_process_for_packet(const uint8_t *packet, size_t len, bool outbound);
