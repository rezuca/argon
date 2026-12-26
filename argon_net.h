#ifndef ARGON_NET_H
#define ARGON_NET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARGON_MAX_PORTS 16

typedef struct {
    uint16_t host_port;
    uint16_t container_port;
    char proto[8];   /* tcp | udp */
} argon_port_map_t;

int argon_parse_port_map(const char *spec, argon_port_map_t *out);
int argon_write_guest_dns(const char *rootfs, const char *hostname,
                          const char *nameserver);
int argon_net_create_veth(const char *id, int child_pid, const char *bridge);
int argon_net_setup_nat(const char *subnet, const char *ext_if);
int argon_net_forward_tcp(uint16_t host_port, const char *target_ip, uint16_t target_port);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_NET_H */
