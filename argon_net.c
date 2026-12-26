#define _GNU_SOURCE
#include "argon_net.h"
#include "argon_sys.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

int argon_parse_port_map(const char *spec, argon_port_map_t *out) {
    if (!spec || !spec[0] || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    snprintf(out->proto, sizeof(out->proto), "tcp");

    char tmp[64];
    size_t len = strlen(spec);
    if (len >= sizeof(tmp)) return -EINVAL;
    memcpy(tmp, spec, len + 1);

    char *slash = strchr(tmp, '/');
    if (slash) {
        *slash = '\0';
        if (strcmp(slash + 1, "udp") == 0) {
            snprintf(out->proto, sizeof(out->proto), "udp");
        } else if (strcmp(slash + 1, "tcp") != 0) {
            return -EINVAL;
        }
    }

    char *colon = strchr(tmp, ':');
    if (!colon) return -EINVAL;
    *colon = '\0';

    long hp = strtol(tmp, NULL, 10);
    long cp = strtol(colon + 1, NULL, 10);
    if (hp <= 0 || hp > 65535 || cp <= 0 || cp > 65535) return -EINVAL;

    out->host_port = (uint16_t)hp;
    out->container_port = (uint16_t)cp;
    return 0;
}

int argon_write_guest_dns(const char *rootfs, const char *hostname,
                          const char *nameserver) {
    if (!rootfs || !rootfs[0]) return -EINVAL;
    char etc_dir[PATH_MAX];
    int n = snprintf(etc_dir, sizeof(etc_dir), "%s/etc", rootfs);
    if (n < 0 || (size_t)n >= sizeof(etc_dir)) return -ENAMETOOLONG;
    argon_mkdir_p(etc_dir, 0755);

    char path[PATH_MAX + 32];
    char body[256];
    const char *ns = (nameserver && nameserver[0]) ? nameserver : "1.1.1.1";
    snprintf(path, sizeof(path), "%s/resolv.conf", etc_dir);
    snprintf(body, sizeof(body), "nameserver %s\nnameserver 8.8.8.8\n", ns);
    int rc = argon_write_file(path, body);
    if (rc < 0) return rc;

    const char *hn = (hostname && hostname[0]) ? hostname : "argon-box";
    snprintf(path, sizeof(path), "%s/hosts", etc_dir);
    snprintf(body, sizeof(body), "127.0.0.1 localhost %s\n::1 localhost %s\n", hn, hn);
    return argon_write_file(path, body);
}

static int run_ip(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        execvp("ip", argv);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -EIO;
}

int argon_net_create_veth(const char *id, int child_pid, const char *bridge) {
    if (!id || !id[0] || child_pid <= 0) return -EINVAL;
    char host_if[32], guest_if[32], pid_str[16];
    snprintf(host_if, sizeof(host_if), "ar%.8s-h", id);
    snprintf(guest_if, sizeof(guest_if), "ar%.8s-g", id);
    snprintf(pid_str, sizeof(pid_str), "%d", child_pid);

    char *add_argv[] = { "ip", "link", "add", host_if, "type", "veth", "peer", "name", guest_if, NULL };
    int rc = run_ip(add_argv);
    if (rc < 0) return rc;

    char *ns_argv[] = { "ip", "link", "set", guest_if, "netns", pid_str, NULL };
    if ((rc = run_ip(ns_argv)) < 0) return rc;

    char *up_argv[] = { "ip", "link", "set", host_if, "up", NULL };
    (void)run_ip(up_argv);

    if (bridge && bridge[0]) {
        char *br_argv[] = { "ip", "link", "set", host_if, "master", (char *)bridge, NULL };
        (void)run_ip(br_argv);
    }
    return 0;
}

int argon_net_setup_nat(const char *subnet, const char *ext_if) {
    if (!subnet || !subnet[0]) return -EINVAL;
    const char *iface = (ext_if && ext_if[0]) ? ext_if : "eth0";
    char *argv[] = {
        "iptables", "-t", "nat", "-A", "POSTROUTING",
        "-s", (char *)subnet, "-o", (char *)iface, "-j", "MASQUERADE", NULL
    };
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        execvp("iptables", argv);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -EIO;
}

static void relay_bidirectional(int a, int b) {
    char buf[4096];
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(a, &rfds);
        FD_SET(b, &rfds);
        int mx = (a > b ? a : b) + 1;
        if (select(mx, &rfds, NULL, NULL, NULL) <= 0) break;
        if (FD_ISSET(a, &rfds)) {
            ssize_t n = read(a, buf, sizeof(buf));
            if (n <= 0) break;
            if (write(b, buf, (size_t)n) != n) break;
        }
        if (FD_ISSET(b, &rfds)) {
            ssize_t n = read(b, buf, sizeof(buf));
            if (n <= 0) break;
            if (write(a, buf, (size_t)n) != n) break;
        }
    }
}

int argon_net_forward_tcp(uint16_t host_port, const char *target_ip, uint16_t target_port) {
    if (!target_ip || !target_ip[0] || host_port == 0 || target_port == 0) return -EINVAL;

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return -errno;
    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(host_port);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 16) != 0) {
        int e = errno;
        close(srv);
        return -e;
    }

    printf("[argon:fwd] 0.0.0.0:%u -> %s:%u (tcp)\n",
           (unsigned)host_port, target_ip, (unsigned)target_port);
    fflush(stdout);

    for (;;) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            int dst = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in daddr;
            memset(&daddr, 0, sizeof(daddr));
            daddr.sin_family = AF_INET;
            daddr.sin_port = htons(target_port);
            if (dst >= 0 && inet_pton(AF_INET, target_ip, &daddr.sin_addr) == 1 &&
                connect(dst, (struct sockaddr *)&daddr, sizeof(daddr)) == 0) {
                relay_bidirectional(cli, dst);
            }
            if (dst >= 0) close(dst);
            close(cli);
            _exit(0);
        }
        close(cli);
        while (waitpid(-1, NULL, WNOHANG) > 0) {}
    }
    close(srv);
    return 0;
}
