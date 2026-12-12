// gvctl —— gv v2.0.0 的全功能客户端
//
//   gvctl <pid> base <模块名片段>     查模块基址（命令 13）
//   gvctl <pid> threads              列线程（命令 14）
//   gvctl <pid> read <addr> [len]    读内存（命令 8）
//   gvctl <pid> ptr <addr>           读 8 字节指针（命令 15）
//   gvctl <pid> bp <addr> [type] [len]  设硬件断点（命令 9）
//   gvctl rec                        取断点命中记录（命令 10）
//   gvctl clr                        清记录（命令 11）
//   gvctl delbp                      撤销断点（命令 12）
//
// type: 1=读 2=写 3=读写 4=执行；len: 1/2/4/8

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <linux/netlink.h>

#define GV_MAGIC        0x31435647u
#define GV_CMD_READ_MEM 8
#define GV_CMD_SET_BP   9
#define GV_CMD_GET_BP   10
#define GV_CMD_CLR_BP   11
#define GV_CMD_DEL_BP   12
#define GV_CMD_MOD_BASE 13
#define GV_CMD_LIST_THR 14
#define GV_CMD_READ_PTR 15

struct gv_hdr {
    uint32_t magic;
    uint32_t cmd;
    uint32_t a[5];
    char     str[64];
} __attribute__((packed));

struct gv_pkt {
    uint64_t ts;
    uint32_t len;
    uint16_t sport;
    uint16_t dport;
    uint8_t  dir;
    uint8_t  pad[3];
    uint8_t  data[];
} __attribute__((packed));

struct gv_mem_hdr {
    uint32_t pid;
    uint32_t got;
    uint64_t addr;
    uint8_t  data[];
} __attribute__((packed));

struct modinfo { uint64_t base, size; } __attribute__((packed));
struct thrinfo { uint32_t tid; char comm[16]; } __attribute__((packed));
struct ptrec   { uint64_t addr, val; uint32_t got, pad; } __attribute__((packed));

struct gv_bp_rec {
    uint64_t pc, lr, sp, bp_addr;
    uint64_t x[8];
    uint32_t pid, pad;
} __attribute__((packed));

static int nl_open(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK);
    if (fd < 0) { perror("socket"); return -1; }
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_pid    = (uint32_t)getpid();
    sa.nl_groups = 1;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind"); close(fd); return -1;
    }
    struct timeval tv = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

static int send_cmd(int fd, uint32_t cmd, uint32_t a0, uint32_t a1,
                    uint32_t a2, uint32_t a3, uint32_t a4, const char *str,
                    uint32_t seq)
{
    uint8_t buf[sizeof(struct nlmsghdr) + sizeof(struct gv_hdr)];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_len = sizeof(buf);
    nlh->nlmsg_seq = seq;
    nlh->nlmsg_pid = (uint32_t)getpid();
    struct gv_hdr *h = (struct gv_hdr *)NLMSG_DATA(nlh);
    h->magic = GV_MAGIC;
    h->cmd = cmd;
    h->a[0] = a0; h->a[1] = a1; h->a[2] = a2; h->a[3] = a3; h->a[4] = a4;
    if (str) { strncpy(h->str, str, sizeof(h->str) - 1); }
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    return sendto(fd, buf, sizeof(buf), 0, (struct sockaddr *)&sa, sizeof(sa)) < 0 ? -1 : 0;
}

static void hexdump(uint64_t addr, const uint8_t *d, uint32_t n)
{
    for (uint32_t i = 0; i < n; i += 16) {
        printf("%012llx  ", (unsigned long long)(addr + i));
        for (uint32_t j = i; j < i + 16 && j < n; j++) printf("%02x ", d[j]);
        printf(" ");
        for (uint32_t j = i; j < i + 16 && j < n; j++) {
            uint8_t c = d[j];
            printf("%c", (c >= 32 && c < 127) ? c : '.');
        }
        printf("\n");
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
          "用法:\n"
          "  gvctl <pid> base <模块名片段>\n"
          "  gvctl <pid> threads\n"
          "  gvctl <pid> read <addr_hex> [len]\n"
          "  gvctl <pid> ptr <addr_hex>\n"
          "  gvctl <pid> bp <addr_hex> [type] [len]\n"
          "  gvctl rec | clr | delbp\n");
        return 1;
    }
    if (argc < 3 && strcmp(argv[1], "rec") && strcmp(argv[1], "clr") && strcmp(argv[1], "delbp")) {
        fprintf(stderr, "缺少参数\n");
        return 1;
    }

    const char *op = argv[1];
    int fd = nl_open();
    if (fd < 0) return 1;
    static uint8_t rbuf[65536];
    uint32_t seq = 1;

    /* rec / clr / delbp 不需要 pid */
    if (!strcmp(op, "rec") || !strcmp(op, "clr") || !strcmp(op, "delbp")) {
        uint32_t cmd = !strcmp(op, "rec") ? GV_CMD_GET_BP
                     : !strcmp(op, "clr") ? GV_CMD_CLR_BP : GV_CMD_DEL_BP;
        if (send_cmd(fd, cmd, 0, 0, 0, 0, 0, NULL, seq++) < 0) return 1;
        int n = 0;
        if (cmd == GV_CMD_GET_BP) {
            while (1) {
                ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
                if (rn <= 0) break;
                if (rn < (ssize_t)(NLMSG_HDRLEN + sizeof(struct gv_pkt))) continue;
                struct gv_pkt *p = (struct gv_pkt *)NLMSG_DATA((struct nlmsghdr *)rbuf);
                if (p->dir != 6) continue;
                struct gv_bp_rec *r = (struct gv_bp_rec *)p->data;
                printf("#%d pc=0x%llx bp=0x%llx lr=0x%llx sp=0x%llx tid=%u\n",
                       ++n, (unsigned long long)r->pc,
                       (unsigned long long)r->bp_addr,
                       (unsigned long long)r->lr,
                       (unsigned long long)r->sp, r->pid);
                printf("     x0=%llx x1=%llx x2=%llx x3=%llx\n",
                       (unsigned long long)r->x[0], (unsigned long long)r->x[1],
                       (unsigned long long)r->x[2], (unsigned long long)r->x[3]);
            }
            if (!n) printf("没有记录（断点没触发，或还没设断点）\n");
        }
        close(fd);
        return 0;
    }

    uint32_t pid = (uint32_t)strtoul(argv[1], nullptr, 0);
    const char *sub = argv[2];

    if (!strcmp(sub, "base") && argc > 3) {
        if (send_cmd(fd, GV_CMD_MOD_BASE, pid, 0, 0, 0, 0, argv[3], seq++) < 0) return 1;
        for (;;) {
            ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
            if (rn <= 0) break;
            if (rn < (ssize_t)(NLMSG_HDRLEN + sizeof(struct gv_pkt))) continue;
            struct gv_pkt *p = (struct gv_pkt *)NLMSG_DATA((struct nlmsghdr *)rbuf);
            if (p->dir != 9) continue;
            struct modinfo *m = (struct modinfo *)p->data;
            if (m->base)
                printf("%s  base=0x%llx  size=0x%llx\n", argv[3],
                       (unsigned long long)m->base, (unsigned long long)m->size);
            else
                printf("%s  未找到\n", argv[3]);
            break;
        }
    } else if (!strcmp(sub, "threads")) {
        if (send_cmd(fd, GV_CMD_LIST_THR, pid, 0, 0, 0, 0, NULL, seq++) < 0) return 1;
        int n = 0;
        for (;;) {
            ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
            if (rn <= 0) break;
            if (rn < (ssize_t)(NLMSG_HDRLEN + sizeof(struct gv_pkt))) continue;
            struct gv_pkt *p = (struct gv_pkt *)NLMSG_DATA((struct nlmsghdr *)rbuf);
            if (p->dir != 10) continue;
            struct thrinfo *t = (struct thrinfo *)p->data;
            printf("%-8u %s\n", t->tid, t->comm);
            n++;
        }
        printf("共 %d 个线程\n", n);
    } else if (!strcmp(sub, "read") && argc > 3) {
        uint64_t addr = strtoull(argv[3], nullptr, 16);
        uint32_t len = (argc > 4) ? (uint32_t)strtoul(argv[4], nullptr, 0) : 64;
        if (send_cmd(fd, GV_CMD_READ_MEM, pid,
                     (uint32_t)(addr & 0xffffffffu), (uint32_t)(addr >> 32),
                     len, 0, NULL, seq++) < 0) return 1;
        uint32_t total = 0;
        while (total < len) {
            ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
            if (rn <= 0) break;
            if (rn < (ssize_t)(NLMSG_HDRLEN + sizeof(struct gv_pkt))) continue;
            struct gv_pkt *p = (struct gv_pkt *)NLMSG_DATA((struct nlmsghdr *)rbuf);
            if (p->dir != 5) continue;
            struct gv_mem_hdr *m = (struct gv_mem_hdr *)p->data;
            if (m->got == 0) { printf("读不到\n"); break; }
            hexdump(addr + total, m->data, m->got);
            total += m->got;
            if (m->got < 1008) break;
        }
        fprintf(stderr, "共读 %u 字节\n", total);
    } else if (!strcmp(sub, "ptr") && argc > 3) {
        uint64_t addr = strtoull(argv[3], nullptr, 16);
        if (send_cmd(fd, GV_CMD_READ_PTR, pid,
                     (uint32_t)(addr & 0xffffffffu), (uint32_t)(addr >> 32),
                     0, 0, NULL, seq++) < 0) return 1;
        for (;;) {
            ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
            if (rn <= 0) break;
            if (rn < (ssize_t)(NLMSG_HDRLEN + sizeof(struct gv_pkt))) continue;
            struct gv_pkt *p = (struct gv_pkt *)NLMSG_DATA((struct nlmsghdr *)rbuf);
            if (p->dir != 11) continue;
            struct ptrec *r = (struct ptrec *)p->data;
            if (r->got) printf("[0x%llx] -> 0x%llx\n",
                               (unsigned long long)r->addr, (unsigned long long)r->val);
            else printf("[0x%llx] 不可读\n", (unsigned long long)r->addr);
            break;
        }
    } else if (!strcmp(sub, "bp") && argc > 3) {
        uint64_t addr = strtoull(argv[3], nullptr, 16);
        uint32_t type = (argc > 4) ? (uint32_t)atoi(argv[4]) : 1;
        uint32_t len  = (argc > 5) ? (uint32_t)atoi(argv[5]) : 4;
        if (send_cmd(fd, GV_CMD_SET_BP, pid,
                     (uint32_t)(addr & 0xffffffffu), (uint32_t)(addr >> 32),
                     type, len, NULL, seq++) < 0) return 1;
        for (;;) {
            ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
            if (rn <= 0) break;
            if (rn < (ssize_t)(NLMSG_HDRLEN + sizeof(struct gv_pkt))) continue;
            struct gv_pkt *p = (struct gv_pkt *)NLMSG_DATA((struct nlmsghdr *)rbuf);
            if (p->dir != 8) continue;
            int64_t rc;
            memcpy(&rc, p->data, sizeof(rc));
            if (rc == 0)
                printf("断点已设: 0x%llx type=%u len=%u\n",
                       (unsigned long long)addr, type, len);
            else
                printf("设断点失败: %lld\n", (long long)rc);
            break;
        }
    } else {
        fprintf(stderr, "未知操作 %s\n", sub);
        close(fd);
        return 1;
    }

    close(fd);
    return 0;
}
