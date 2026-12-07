#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef bool (*winapp_profile_exists_fn)(const char *name);

bool winapp_add_rule(const char *spec);
bool winapp_load_rules(const char *filename);
bool winapp_validate_rules(winapp_profile_exists_fn profile_exists);
bool winapp_is_app_only_profile(const char *name);
bool winapp_has_rules(void);
bool winapp_flow_start(void);
void winapp_flow_stop(void);
const char *winapp_profile_for_packet(const uint8_t *packet, size_t len, bool outbound);
