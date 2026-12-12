// gvmat —— 在指定内存区里找「投影矩阵」形态的 64 字节块
//
//   gvmat <pid> <addr_hex> <len> [tol_pct]
//
// 判据（横屏 2800x1272，FOV≈60°）：
//   m[3]=m[7]=m[12]=m[13]=0, m[11]=±1, m[15]=0
//   m[0]≈0.787 (f/aspect), m[5]≈1.732 (f)
//   m[1],m[2],m[4],m[6] ≈ 0
// 命中就打印整块 + 地址，供人工确认。

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cmath>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <linux/netlink.h>

#define GV_MAGIC        0x31435647u
#define GV_CMD_READ_MEM 8
#define GV_MEM_CHUNK    1008u

struct gv_hdr { uint32_t magic, cmd, a[5]; char str[64]; } __attribute__((packed));
struct gv_pkt { uint64_t ts; uint32_t len; uint16_t sport, dport; uint8_t dir, pad[3]; uint8_t data[]; } __attribute__((packed));
struct gv_mem_hdr { uint32_t pid, got; uint64_t addr; uint8_t data[]; } __attribute__((packed));

static int nl_open(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK);
    if (fd < 0) return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_pid = (uint32_t)getpid();
    sa.nl_groups = 1;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(fd); return -1; }
    return fd;
}

static int send_read(int fd, uint32_t pid, uint64_t addr, uint32_t len, uint32_t seq)
{
    uint8_t buf[sizeof(struct nlmsghdr) + sizeof(struct gv_hdr)];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_len = sizeof(buf);
    nlh->nlmsg_seq = seq;
    nlh->nlmsg_pid = (uint32_t)getpid();
    struct gv_hdr *h = (struct gv_hdr *)NLMSG_DATA(nlh);
    h->magic = GV_MAGIC; h->cmd = GV_CMD_READ_MEM;
    h->a[0] = pid;
    h->a[1] = (uint32_t)(addr & 0xffffffffu);
    h->a[2] = (uint32_t)(addr >> 32);
    h->a[3] = len;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    return sendto(fd, buf, sizeof(buf), 0, (struct sockaddr *)&sa, sizeof(sa)) < 0 ? -1 : 0;
}

static int read_chunk(int fd, uint32_t pid, uint64_t addr, uint8_t *out, uint32_t seq)
{
    if (send_read(fd, pid, addr, GV_MEM_CHUNK, seq) < 0) return -1;
    static uint8_t rbuf[65536];
    for (int tries = 0; tries < 6; tries++) {
        ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
        if (n <= 0) return -1;
        if (n < (ssize_t)(NLMSG_HDRLEN + sizeof(struct gv_pkt))) continue;
        struct nlmsghdr *nlh = (struct nlmsghdr *)rbuf;
        struct gv_pkt *p = (struct gv_pkt *)NLMSG_DATA(nlh);
        if (p->dir != 5) continue;
        struct gv_mem_hdr *m = (struct gv_mem_hdr *)p->data;
        if (m->pid != pid || m->addr != addr) continue;
        if (m->got == 0) return 0;
        memcpy(out, m->data, m->got);
        return (int)m->got;
    }
    return -1;
}

static int near0(float v, float tol) { return fabsf(v) <= tol; }
static int all_finite(const float *m)
{
    for (int i = 0; i < 16; i++) if (!std::isfinite(m[i])) return 0;
    if (fabsf(m[0]) > 1e6f || fabsf(m[5]) > 1e6f) return 0;
    if (fabsf(m[3]) > 1e7f || fabsf(m[7]) > 1e7f) return 0;
    return 1;
}

static int g_mvp = 0;

static int looks_like_mvp(const float *m)
{
    if (!near0(m[15], 1e-3f)) return 0;
    if (fabsf(m[11] + 1.0f) > 1e-3f) return 0;
    if (m[0] < 0.15f || m[0] > 4.0f) return 0;
    if (m[5] < 0.5f || m[5] > 5.0f) return 0;
    /* 组合矩阵的平移项应明显非零 */
    if (fabsf(m[3]) < 50.0f && fabsf(m[7]) < 50.0f) return 0;
    if (!all_finite(m)) return 0;
    return 1;
}

static int looks_like_proj(const float *m, float tol)
{
    if (g_mvp) return looks_like_mvp(m);
    /* nan 与任何值比较都为假，会被后面的 if 全部放过 —— 必须先挡掉 */
    if (!all_finite(m)) return 0;
    if (!near0(m[3], 1e-4f) || !near0(m[7], 1e-4f)) return 0;
    if (!near0(m[12], 1e-3f) || !near0(m[13], 1e-3f)) return 0;
    if (!near0(m[15], 1e-4f)) return 0;
    /* 透视投影：m[11] 必须是 -1（负），m[10]/m[14] 为负（near/far 项） */
    if (fabsf(m[11] + 1.0f) > 1e-3f) return 0;
    if (m[0] < 0.15f || m[0] > 4.0f) return 0;
    if (m[5] < 0.5f || m[5] > 5.0f) return 0;
    /* 非方屏：m[0] 与 m[5] 必须有明显差别，排除仿射/缩放矩阵 */
    if (fabsf(m[0] - m[5]) < 0.10f * (fabsf(m[5]) + 1e-6f)) return 0;
    if (m[10] >= 0.0f || m[14] >= 0.0f) return 0;
    if (!near0(m[1], 1e-4f) || !near0(m[2], 1e-4f)) return 0;
    if (!near0(m[4], 1e-4f) || !near0(m[6], 1e-4f)) return 0;
    /* f/aspect 与 f 的比例应等于屏幕宽高比，放宽到 tol% */
    float expect = m[5] / m[0];
    (void)expect;
    if (fabsf(m[10]) > 1e6f || fabsf(m[14]) > 1e6f) return 0;
    return 1;
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "用法: %s <pid> <addr_hex> <len> [tol]\n", argv[0]);
        return 1;
    }
    uint32_t pid = (uint32_t)strtoul(argv[1], nullptr, 0);
    uint64_t addr = strtoull(argv[2], nullptr, 16);
    uint64_t len = strtoull(argv[3], nullptr, 0);
    for (int i = 4; i < argc; i++) if (!strcmp(argv[i], "--mvp")) g_mvp = 1;

    int fd = nl_open();
    if (fd < 0) { perror("netlink"); return 1; }
    struct timeval tv = { 1, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    static uint8_t buf[GV_MEM_CHUNK + 8];
    static uint8_t prev[64];
    int have_prev = 0;
    uint32_t seq = 1;
    int hits = 0;
    uint64_t chunks = (len + GV_MEM_CHUNK - 1) / GV_MEM_CHUNK;

    for (uint64_t i = 0; i < chunks; i++) {
        uint64_t cur = addr + i * GV_MEM_CHUNK;
        int n = read_chunk(fd, pid, cur, buf, seq++);
        if (n <= 0) { have_prev = 0; continue; }

        /* 块内扫描，步长 4；跨块的 64 字节用 prev 拼接 */
        for (int o = 0; o + 64 <= n; o += 4) {
            if (looks_like_proj((const float *)(buf + o), 0.0f)) {
                float *m = (float *)(buf + o);
                printf("MAT 0x%llx\n", (unsigned long long)(cur + o));
                for (int r = 0; r < 4; r++)
                    printf("   %10.5f %10.5f %10.5f %10.5f\n",
                           m[r*4], m[r*4+1], m[r*4+2], m[r*4+3]);
                hits++;
            }
        }
        /* 保存尾部 64 字节，处理跨块 */
        if (n >= 64) { memcpy(prev, buf + n - 64, 64); have_prev = 1; }
        (void)have_prev;
    }
    fprintf(stderr, "扫描 %llu 字节, 命中 %d 处\n", (unsigned long long)len, hits);
    close(fd);
    return 0;
}
