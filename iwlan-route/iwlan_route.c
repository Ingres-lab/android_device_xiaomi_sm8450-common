/*
 * SPDX-FileCopyrightText: Neo
 * SPDX-License-Identifier: Apache-2.0
 *
 * neo-iwlan-route: route modem (IWLAN / Wi-Fi calling) traffic out over Wi-Fi.
 *
 * For VoWiFi the modem sends its ePDG DNS and IKE/ESP packets up to the AP
 * through the reverse rmnet device r_rmnet_data0, and the AP forwards them out
 * of wlan0. netmgrd installs the FORWARD accept rules for that pair, but on the
 * 6.6 kernel no policy rule selects a routing table for packets that arrive on
 * r_rmnet_data0, so they hit netd's final "unreachable" rule and IMS fails with
 * "WiFi_Error03-DNS Error".
 *
 * This daemon keeps one rule per address family, of the same shape netd uses
 * for tethering:
 *
 *     21000: from all iif r_rmnet_data0 lookup <wlan0 table>
 *
 * netd's table for an interface is its ifindex + 1000. The rule is re-applied
 * whenever wlan0 or r_rmnet_data0 changes, because netd flushes every policy
 * rule when it starts and wlan0's ifindex changes if the Wi-Fi driver reloads.
 */

#include <errno.h>
#include <linux/fib_rules.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LOG_TAG "neo-iwlan-route"
#include <log/log.h>

#define IIF_NAME "r_rmnet_data0"
#define OIF_NAME "wlan0"
#define RULE_PRIO 21000
#define ROUTE_TABLE_OFFSET_FROM_INDEX 1000 /* netd RouteController.h */

struct rule_req {
    struct nlmsghdr nh;
    struct fib_rule_hdr frh;
    char attrs[128];
};

static void add_attr(struct nlmsghdr *nh, unsigned short type, const void *data, size_t len)
{
    struct rtattr *rta = (struct rtattr *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));

    rta->rta_type = type;
    rta->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(rta), data, len);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

/* Send one request and return 0 or the negative errno from the kernel's ack. */
static int rule_request(int fd, int type, int family, unsigned int table)
{
    static unsigned int seq;
    struct rule_req req;
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    char buf[512];
    unsigned int prio = RULE_PRIO;
    ssize_t len;

    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.frh));
    req.nh.nlmsg_type = type;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    if (type == RTM_NEWRULE)
        req.nh.nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
    req.nh.nlmsg_seq = ++seq;
    req.frh.family = family;
    req.frh.action = FR_ACT_TO_TBL;
    /* RT_TABLE_UNSPEC on delete matches the rule whatever table it points at. */
    req.frh.table = table < 256 ? table : RT_TABLE_UNSPEC;

    add_attr(&req.nh, FRA_PRIORITY, &prio, sizeof(prio));
    add_attr(&req.nh, FRA_IIFNAME, IIF_NAME, sizeof(IIF_NAME));
    if (table)
        add_attr(&req.nh, FRA_TABLE, &table, sizeof(table));

    if (sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0)
        return -errno;

    for (;;) {
        len = recv(fd, buf, sizeof(buf), 0);
        if (len < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, len);
             nh = NLMSG_NEXT(nh, len)) {
            if (nh->nlmsg_seq == seq && nh->nlmsg_type == NLMSG_ERROR)
                return ((struct nlmsgerr *)NLMSG_DATA(nh))->error;
        }
    }
}

/* ifindex of OIF_NAME via RTM_GETLINK, or 0 if it does not exist. */
static unsigned int oif_index(int fd)
{
    static unsigned int seq = 0x80000000u;
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[64];
    } req;
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    char buf[8192];
    ssize_t len;

    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifi));
    req.nh.nlmsg_type = RTM_GETLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST;
    req.nh.nlmsg_seq = ++seq;
    req.ifi.ifi_family = AF_UNSPEC;
    add_attr(&req.nh, IFLA_IFNAME, OIF_NAME, sizeof(OIF_NAME));

    if (sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0)
        return 0;
    for (;;) {
        len = recv(fd, buf, sizeof(buf), 0);
        if (len < 0) {
            if (errno == EINTR)
                continue;
            return 0;
        }
        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, len);
             nh = NLMSG_NEXT(nh, len)) {
            if (nh->nlmsg_seq != seq)
                continue;
            if (nh->nlmsg_type == RTM_NEWLINK)
                return ((struct ifinfomsg *)NLMSG_DATA(nh))->ifi_index;
            if (nh->nlmsg_type == NLMSG_ERROR)
                return 0; /* -ENODEV: no wlan0 */
        }
    }
}

/* Remove every copy of our rule pointing anywhere but keep_table (0: remove all). */
static void del_other_rules(int fd, int family, unsigned int keep_table, unsigned int old_table)
{
    int err;

    if (keep_table) {
        /* Only a rule for the previous table can be stale; leave the right one in place. */
        if (old_table && old_table != keep_table)
            rule_request(fd, RTM_DELRULE, family, old_table);
        return;
    }
    do {
        err = rule_request(fd, RTM_DELRULE, family, 0);
    } while (err == 0);
    if (err != -ENOENT)
        ALOGW("del %s rule: %s", family == AF_INET ? "IPv4" : "IPv6", strerror(-err));
}

static void sync_rules(int fd)
{
    static const int families[] = { AF_INET, AF_INET6 };
    static unsigned int last_table;
    unsigned int ifindex = oif_index(fd);
    unsigned int table = ifindex ? ifindex + ROUTE_TABLE_OFFSET_FROM_INDEX : 0;
    int added = 0;

    for (size_t i = 0; i < sizeof(families) / sizeof(families[0]); i++) {
        int family = families[i];

        if (table) {
            /* EEXIST: the right rule is already there (the common case). */
            int err = rule_request(fd, RTM_NEWRULE, family, table);

            if (err == 0)
                added = 1;
            else if (err != -EEXIST)
                ALOGE("add %s rule: %s", family == AF_INET ? "IPv4" : "IPv6", strerror(-err));
        }
        del_other_rules(fd, family, table, last_table);
    }

    if (added)
        ALOGI("iif %s -> table %u (%s)", IIF_NAME, table, OIF_NAME);
    else if (!table && last_table)
        ALOGI("%s gone, rules removed", OIF_NAME);
    last_table = table;
}

/* True when a link notification concerns one of the two interfaces. */
static int is_relevant(struct nlmsghdr *nh)
{
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    int len = IFLA_PAYLOAD(nh);

    if (nh->nlmsg_type != RTM_NEWLINK && nh->nlmsg_type != RTM_DELLINK)
        return 0;
    for (struct rtattr *rta = IFLA_RTA(ifi); RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
        if (rta->rta_type == IFLA_IFNAME) {
            const char *name = RTA_DATA(rta);
            return !strcmp(name, OIF_NAME) || !strcmp(name, IIF_NAME);
        }
    }
    return 0;
}

int main(void)
{
    struct sockaddr_nl groups = { .nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK };
    int req_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    int mon_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    char buf[16384];

    if (req_fd < 0 || mon_fd < 0 ||
        bind(mon_fd, (struct sockaddr *)&groups, sizeof(groups)) < 0) {
        ALOGE("netlink setup: %s", strerror(errno));
        return 1;
    }

    sync_rules(req_fd);

    for (;;) {
        ssize_t len = recv(mon_fd, buf, sizeof(buf), 0);
        int relevant = 0;

        if (len < 0) {
            if (errno == EINTR)
                continue;
            /* ENOBUFS: events were lost, so resync rather than guess. */
            if (errno == ENOBUFS) {
                sync_rules(req_fd);
                continue;
            }
            ALOGE("netlink recv: %s", strerror(errno));
            return 1;
        }
        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, len);
             nh = NLMSG_NEXT(nh, len))
            relevant |= is_relevant(nh);
        if (relevant)
            sync_rules(req_fd);
    }
}
