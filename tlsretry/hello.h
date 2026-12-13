#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

// The input must be exactly the payload of one TLS handshake record.
bool retry_server_name(const uint8_t *buf, size_t len, char host[254]);
