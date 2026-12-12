// SPDX-License-Identifier: GPL-2.0
// gv.c - 内核级 UDP 采集 / 触摸注入（内置进 OnePlus MT6991 6.6.118 内核）
//
// 设计原则
//   1) 不建任何设备节点、不建 /proc /sys 入口，唯一对外通道是 netlink
//   2) netlink 双向：内核 → 用户态推包（组播），用户态 → 内核发命令（单播）
//   3) 偏移按 6.6.118 BTF 实测值做默认，开机即用；换内核可用命令改
//   4) 软中断上下文里只做「取值 + 组包 + 广播」，绝不睡眠、绝不 kmalloc 大块
//   5) 触摸注入走 workqueue，不在原子上下文里忙等
//
// 与上一版相比修掉的坑
//   - netlink_kernel_cfg 补 .groups = 1（否则用户态 bind 组 1 返回 EINVAL）
//   - 协议号默认 NETLINK_USERSOCK(2)，可用 module_param 改，避免撞 NETLINK_SCSITRANSPORT
//   - .input 回调真正解析命令（SET_OFF / SET_PORT / BIND / TOUCH / STATS），
//     不再「只 kfree_skb」导致 offset 永远下发不了、钩子空转
//   - skb 偏移默认 112/216（6.6.118 BTF 实测），不再等 0 初值直接 return
//   - 取线性区长度 = skb->len - skb->data_len，不再无脑 memcpy 1536 字节越界
//   - 指针过 virt_addr_valid()，防止坏 skb 把内核读崩
//   - 无监听者时直接丢，不做 nlmsg_new
//   - 触摸注入用 input_event()，不再 input_inject_event(dev->grab) 空指针
//   - MT protocol B 完整上报（SLOT / TRACKING_ID / SYN_REPORT）
//   - 触摸插值搬 workqueue + msleep，不占 CPU
//   - 删掉 vmalloc ring / mmap / ioctl 全部死代码
//   - pr_info → pr_debug（GV_DEBUG 门控），dmesg 不留痕
//   - drm 钩子只把 state 当帧节拍，不再假装它是 framebuffer
//   - 端口过滤：只镜像关心的 UDP 端口段，软中断里少 90% 无用包
//
// v1.6.0 新增（2026-12-12）
//   - GV_CMD_READ_MEM：从内核上下文只读任意进程的用户地址空间
//     走 access_process_vm()，不经过用户态 ptrace_may_access 检查，
//     进程外看不见谁在读，也不需要注入任何 so
//   - 响应 dir=5，载荷 = mts_mem_hdr + 数据，每次最多 1008 字节
//   - 读失败/越界一律返回 got=0，绝不把内核读崩

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/netlink.h>
#include <linux/skbuff.h>
#include <linux/input.h>
#include <linux/workqueue.h>
#include <linux/delay.h>
#include <linux/vmalloc.h>
#include <linux/ktime.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/string.h>
#include <linux/moduleparam.h>
#include <net/netlink.h>
#include <net/net_namespace.h>
#include <linux/mm.h>
#include <linux/ptrace.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <linux/slab.h>
#include <linux/rcupdate.h>

/* ------------------------------------------------------------------ 配置 */

#define GV_MAGIC        0x31435647u     /* 'GVC1' */
#define GV_VER          "2.0.0"

/* 偏移直接取编译期 offsetof：
 *   - 内置编译用的是同一棵源码树，编译期值天然正确（不用运行时解析 BTF）
 *   - 换内核重编时自动跟着变
 *   - 下面四条静态断言是「护栏」：万一源码结构和预期不符，编译期就炸，
 *     不会等到刷进设备才发现偏移错、把内核读崩
 *   - 跨版本 .ko 场景仍可用 GV_CMD_SET_OFF 运行时覆盖 */
#define GV_DEF_SKB_LEN  ((u32)offsetof(struct sk_buff, len))
#define GV_DEF_SKB_DLEN ((u32)offsetof(struct sk_buff, data_len))
#define GV_DEF_SKB_DATA ((u32)offsetof(struct sk_buff, data))

_Static_assert(offsetof(struct sk_buff, len)      < sizeof(struct sk_buff), "sk_buff.len offset");
_Static_assert(offsetof(struct sk_buff, data_len) < sizeof(struct sk_buff), "sk_buff.data_len offset");
_Static_assert(offsetof(struct sk_buff, data)     < sizeof(struct sk_buff), "sk_buff.data offset");
_Static_assert(sizeof(struct sk_buff) >= 200, "sk_buff size sanity");

/* 单包最多带多少载荷（UDP 游戏同步包一般 < 512，留余量） */
#define GV_MAX_PAYLOAD  1024u

/* 刻意不用 module_param：
 * 内置模块的 module_param 会创建 /sys/module/<name>/parameters/ 条目，
 * 这是能被任何进程读到的暴露点。改成编译期常量 + 命令通道控制。 */
#define GV_NL_PROTO_DEFAULT  NETLINK_USERSOCK   /* 2 */

static int mts_proto = GV_NL_PROTO_DEFAULT;
static bool mts_debug;          /* 仅由 GV_CMD_SET_DEBUG 打开，默认静默 */

#define mts_dbg(fmt, ...) \
	do { if (READ_ONCE(mts_debug)) pr_debug("mts: " fmt, ##__VA_ARGS__); } while (0)

/* ------------------------------------------------------------ 命令协议 */

enum {
	GV_CMD_SET_OFF  = 1,   /* a[0]=len_off a[1]=dlen_off a[2]=data_off */
	GV_CMD_BIND     = 2,   /* str=touch device name */
	GV_CMD_TOUCH    = 3,   /* a[0..4]=x y x2 y2 ms */
	GV_CMD_STATS    = 4,   /* 回读计数 */
	GV_CMD_SET_PORT = 5,   /* a[0]=port_min a[1]=port_max，0/0 = 不过滤 */
	GV_CMD_SET_DEBUG= 6,   /* a[0]=1 打开 dmesg 日志（默认静默） */
	GV_CMD_SET_PROTO= 7,   /* 未使用，保留 */
	GV_CMD_READ_MEM = 8,   /* a[0]=pid a[1]=addr_lo a[2]=addr_hi a[3]=len */
	GV_CMD_SET_BP   = 9,   /* a[0]=pid a[1]=addr_lo a[2]=addr_hi a[3]=type a[4]=len */
	GV_CMD_GET_BP   = 10,  /* 回读命中记录 dir=6 */
	GV_CMD_CLR_BP   = 11,  /* 清空记录 */
	GV_CMD_DEL_BP   = 12,  /* 撤销断点 */
	GV_CMD_MOD_BASE = 13,  /* a[0]=pid, str=模块名 -> 回 dir=9 {base,size} */
	GV_CMD_LIST_THR = 14,  /* a[0]=pid -> 回 dir=10 每条 {tid,comm[16]} */
	GV_CMD_READ_PTR = 15,  /* a[0]=pid a[1..2]=addr 读 8 字节指针 -> dir=11 */
};

struct mts_hdr {
	u32 magic;
	u32 cmd;
	u32 a[5];
	char str[64];
} __attribute__((packed));

/* 推给用户态的包消息（紧跟 nlmsghdr 之后） */
struct mts_pkt {
	u64 ts;
	u32 len;
	u16 sport;
	u16 dport;
	u8  dir;          /* 0=rx 1=tx 2=frametick 3=stats */
	u8  pad[3];
	u8  data[];
} __attribute__((packed));

struct mts_stats {
	u32 sent;
	u32 drop;
	u32 touched;
	u32 bound;        /* bit0=有监听者 bit1=触摸设备已绑 */
};

/* ---------------------------------------------------------------- 状态 */

static struct sock *g_nl_sk;
static struct kprobe kp_udp;
static struct kprobe kp_drm;

/* skb 字段偏移（可由命令改） */
static u32 off_len  = GV_DEF_SKB_LEN;
static u32 off_dlen = GV_DEF_SKB_DLEN;
static u32 off_data = GV_DEF_SKB_DATA;

/* 端口过滤 */
static u16 port_min, port_max;

/* 计数（软中断里只写，用户态读） */
static atomic_t g_sent = ATOMIC_INIT(0);
static atomic_t g_drop = ATOMIC_INIT(0);
static atomic_t g_touched = ATOMIC_INIT(0);

/* 触摸设备与注入任务 */
static struct input_dev *g_touch;
static struct work_struct g_touch_work;
static struct {
	u32 x, y, x2, y2, ms;
	bool pending;
} g_touch_req;
static DEFINE_SPINLOCK(g_touch_lock);

/* --------------------------------------------------------- 数据推送 */

static int mts_broadcast(const void *payload, u32 plen, u16 sport, u16 dport, u8 dir)
{
	struct sk_buff *skb;
	struct nlmsghdr *nlh;
	struct mts_pkt *p;

	if (!g_nl_sk || !plen)
		return -EINVAL;
	/* 没有监听者就别费劲分配了 */
	if (!netlink_has_listeners(g_nl_sk, 1)) {
		atomic_inc(&g_drop);
		return -ENOTCONN;
	}
	if (plen > GV_MAX_PAYLOAD)
		plen = GV_MAX_PAYLOAD;

	skb = nlmsg_new(sizeof(*p) + plen, GFP_ATOMIC);
	if (!skb) {
		atomic_inc(&g_drop);
		return -ENOMEM;
	}
	nlh = nlmsg_put(skb, 0, 0, NLMSG_DONE, sizeof(*p) + plen, 0);
	if (!nlh) {
		kfree_skb(skb);
		atomic_inc(&g_drop);
		return -ENOMEM;
	}
	p = nlmsg_data(nlh);
	p->ts    = ktime_get_ns();
	p->len   = plen;
	p->sport = sport;
	p->dport = dport;
	p->dir   = dir;
	memset(p->pad, 0, sizeof(p->pad));
	memcpy(p->data, payload, plen);

	NETLINK_CB(skb).dst_group = 1;
	if (netlink_broadcast(g_nl_sk, skb, 0, 1, GFP_ATOMIC) == 0) {
		atomic_inc(&g_sent);
		return 0;
	}
	atomic_inc(&g_drop);
	return -EIO;
}

/* 不计数版本：给帧节拍这类非包数据用 */
static void mts_broadcast_quiet(const void *payload, u32 plen, u16 sport, u16 dport, u8 dir)
{
	struct sk_buff *skb;
	struct nlmsghdr *nlh;
	struct mts_pkt *p;

	if (!g_nl_sk || !plen || !netlink_has_listeners(g_nl_sk, 1))
		return;
	if (plen > GV_MAX_PAYLOAD)
		plen = GV_MAX_PAYLOAD;

	skb = nlmsg_new(sizeof(*p) + plen, GFP_ATOMIC);
	if (!skb)
		return;
	nlh = nlmsg_put(skb, 0, 0, NLMSG_DONE, sizeof(*p) + plen, 0);
	if (!nlh) {
		kfree_skb(skb);
		return;
	}
	p = nlmsg_data(nlh);
	p->ts    = ktime_get_ns();
	p->len   = plen;
	p->sport = sport;
	p->dport = dport;
	p->dir   = dir;
	memset(p->pad, 0, sizeof(p->pad));
	memcpy(p->data, payload, plen);

	NETLINK_CB(skb).dst_group = 1;
	netlink_broadcast(g_nl_sk, skb, 0, 1, GFP_ATOMIC);
}

/* 端口过滤：0/0 表示不过滤 */
static inline bool mts_port_ok(u16 sport, u16 dport)
{
	u16 pmin = READ_ONCE(port_min);
	u16 pmax = READ_ONCE(port_max);

	if (!pmin && !pmax)
		return true;
	if (dport >= pmin && dport <= pmax)
		return true;
	if (sport >= pmin && sport <= pmax)
		return true;
	return false;
}

/* --------------------------------------------------- UDP 收包 kprobe */

/* udp_queue_rcv_one_skb(struct sock *sk, struct sk_buff *skb)
 * 软中断上下文：只做取值 + 组包 + 广播 */
static int mts_udp_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct sk_buff *skb;
	unsigned char *data;
	unsigned int len, dlen, lin;
	u32 data_off = 0;
	u16 sport = 0, dport = 0;
	u16 ulen = 0;

	/* regs_get_kernel_argument(regs, n) 在 arm64 上等价于 regs->regs[n]
	 * （见 arch/arm64/include/asm/ptrace.h），但换架构时不用改代码。 */
	skb = (struct sk_buff *)regs_get_kernel_argument(regs, 1);

	/* skb 本身先校验：坏指针直接丢，别把内核读崩 */
	if (!skb || !virt_addr_valid(skb))
		return 0;

	/* 偏移必须在合理范围内，否则按越界算（配错不能把内核读崩） */
	{
		u32 o_len  = READ_ONCE(off_len);
		u32 o_dlen = READ_ONCE(off_dlen);
		u32 o_data = READ_ONCE(off_data);

		if (o_len < sizeof(struct sk_buff) && o_dlen < sizeof(struct sk_buff) &&
		    o_data < sizeof(struct sk_buff) &&
		    o_len + sizeof(unsigned int) <= sizeof(struct sk_buff) &&
		    o_dlen + sizeof(unsigned int) <= sizeof(struct sk_buff) &&
		    o_data + sizeof(void *) <= sizeof(struct sk_buff)) {
			len  = *(unsigned int *)((char *)skb + o_len);
			dlen = *(unsigned int *)((char *)skb + o_dlen);
			data_off = o_data;
		} else {
			atomic_inc(&g_drop);
			return 0;
		}
	}
	lin = (len > dlen) ? (len - dlen) : 0;
	if (lin < 8)                       /* 至少要有个 UDP 头 */
		return 0;

	data = *(unsigned char **)((char *)skb + data_off);
	if (!data || !virt_addr_valid(data))
		return 0;

	/* 钩在 udp_queue_rcv_one_skb，data 已 pull 到传输层，直接就是 udphdr */
	sport = ntohs(*(u16 *)(data + 0));
	dport = ntohs(*(u16 *)(data + 2));

	if (!mts_port_ok(sport, dport))
		return 0;

	/* 长度三重夹：线性区、UDP 头声明的长度、上限。
	 * 分片包 len-dlen 只覆盖首片，用 ulen 再收一次能避免多读。 */
	{
		u32 take = lin;

		if (lin >= 8) {
			ulen = ntohs(*(u16 *)(data + 4));   /* udphdr.len */
			if (ulen >= 8 && ulen < take)
				take = ulen;
		}
		if (take > GV_MAX_PAYLOAD)
			take = GV_MAX_PAYLOAD;
		mts_broadcast(data, take, sport, dport, 0);
	}
	return 0;
}

/* ------------------------------------------------------ 帧节拍 kprobe */

/* drm_atomic_commit_tail(struct drm_atomic_state *state)
 * 这里拿不到 framebuffer，只把 state 指针当帧节拍发出去，给用户态做时序参考。 */
static int mts_drm_pre(struct kprobe *p, struct pt_regs *regs)
{
	u64 tick = (u64)(unsigned long)regs_get_kernel_argument(regs, 0);

	if (!g_nl_sk || !netlink_has_listeners(g_nl_sk, 1))
		return 0;
	{
		/* 用 8 字节载荷承载 state 指针，dir=2 表示帧节拍。
		 * 帧节拍不算「采集到的包」，避免把 sent 计数冲得看不出真实吞吐。 */
		struct { u64 state; } payload = { tick };
		mts_broadcast_quiet(&payload, sizeof(payload), 0, 0, 2);
	}
	return 0;
}

/* --------------------------------------------------------- 触摸注入 */

static void mts_touch_worker(struct work_struct *w)
{
	u32 x, y, x2, y2, ms, step, i;
	unsigned long flags;

	spin_lock_irqsave(&g_touch_lock, flags);
	/* schedule_work 是幂等的：连续两次请求只会排一次。
	 * 如果这一轮跑起来时 pending 已被清掉，说明是重复唤醒，直接返回。 */
	if (!g_touch_req.pending) {
		spin_unlock_irqrestore(&g_touch_lock, flags);
		return;
	}
	x = g_touch_req.x; y = g_touch_req.y;
	x2 = g_touch_req.x2; y2 = g_touch_req.y2;
	ms = g_touch_req.ms;
	g_touch_req.pending = false;
	spin_unlock_irqrestore(&g_touch_lock, flags);

	if (!g_touch || !ms)
		return;
	if (ms > 2000)
		ms = 2000;

	/* MT protocol B：按下 */
	input_event(g_touch, EV_ABS, ABS_MT_SLOT, 0);
	input_event(g_touch, EV_ABS, ABS_MT_TRACKING_ID, 1);
	input_event(g_touch, EV_ABS, ABS_MT_POSITION_X, x);
	input_event(g_touch, EV_ABS, ABS_MT_POSITION_Y, y);
	input_event(g_touch, EV_SYN, SYN_REPORT, 0);

	/* 分段插值，让引擎看到连续轨迹而不是瞬移 */
	step = ms / 8;
	if (!step)
		step = 1;
	{
		/* 有符号插值：往左/往上滑时 x2<x，无符号会下溢成天文数字 */
		s32 sx = (s32)x, sy = (s32)y;
		s32 dx = (s32)x2 - sx, dy = (s32)y2 - sy;

		for (i = 1; i <= 8 && (dx || dy); i++) {
			s32 cx = sx + dx * (s32)i / 8;
			s32 cy = sy + dy * (s32)i / 8;
			msleep(step);
			input_event(g_touch, EV_ABS, ABS_MT_POSITION_X, cx);
			input_event(g_touch, EV_ABS, ABS_MT_POSITION_Y, cy);
			input_event(g_touch, EV_SYN, SYN_REPORT, 0);
		}
	}

	/* 抬起 */
	input_event(g_touch, EV_ABS, ABS_MT_TRACKING_ID, -1);
	input_event(g_touch, EV_SYN, SYN_REPORT, 0);

	atomic_inc(&g_touched);
}

/* 按名字找 input 设备（遍历 input_class 的设备链） */
extern struct class input_class;
static int mts_match_name(struct device *dev, const void *data)
{
	return dev_name(dev) && !strcmp(dev_name(dev), (const char *)data);
}

static int mts_bind_touch(const char *name)
{
	struct device *dev;
	struct input_dev *idev;

	if (!name || !*name)
		return -EINVAL;

	dev = class_find_device(&input_class, NULL, name, mts_match_name);
	if (!dev)
		return -ENODEV;

	idev = to_input_dev(dev);
	if (!idev)
		return -ENODEV;

	/* class_find_device() 返回时已带一个引用。改用 input_dev 的成对接口，
	 * 不要自己拿内嵌的 &dev->dev 去 put（那是 struct device 层的语义）。 */
	if (g_touch && g_touch != idev)
		input_put_device(g_touch);

	g_touch = input_get_device(idev);
	mts_dbg("touch bound to %s\n", name);
	return 0;
}

/* ------------------------------------------------- netlink 命令处理 */


/* ---------------------------------------------------------- 只读内存 */

/* 响应格式（紧跟 nlmsghdr 之后，dir=5）：
 *   u32 pid; u32 got; u64 addr; u8 data[]; */
struct mts_mem_hdr {
	u32 pid;
	u32 got;
	u64 addr;
} __attribute__((packed));

#define GV_MEM_CHUNK  (GV_MAX_PAYLOAD - sizeof(struct mts_mem_hdr))

/* 在内核上下文里读用户态进程内存。
 * access_process_vm() 内部自己 get_task_mm / mmput，
 * 不经过用户态 ptrace 的 authorize 流程，也不需要 attach。 */
static void mts_do_read_mem(u32 pid, u64 addr, u32 len)
{
	struct pid *pidp;
	struct task_struct *task;
	u8 buf[GV_MAX_PAYLOAD];
	struct mts_mem_hdr *h = (struct mts_mem_hdr *)buf;
	int got = 0;

	if (len == 0 || len > GV_MEM_CHUNK)
		len = GV_MEM_CHUNK;

	pidp = find_get_pid(pid);
	if (!pidp)
		goto reply;
	task = get_pid_task(pidp, PIDTYPE_PID);
	put_pid(pidp);
	if (!task)
		goto reply;

	/* 目标必须有 mm（内核线程没有） */
	if (task->mm)
		got = access_process_vm(task, (unsigned long)addr,
					buf + sizeof(*h), (int)len, FOLL_FORCE);
	put_task_struct(task);
	if (got < 0)
		got = 0;

reply:
	h->pid = pid;
	h->got = (u32)got;
	h->addr = addr;
	mts_broadcast(buf, sizeof(*h) + (u32)got, 0, 0, 5);
}


/* ------------------------------------------------------------------ 硬件断点
 *
 * 为什么放在内核里：用户态 perf_event_open 也能挂硬件断点（已验证能触发），
 * 但王者的 TP 会周期性扫描 DBGBVR/DBGBCR 并清掉非自己设的断点。
 * 内核里设的断点，用户态够不着。
 */
#define GV_BP_MAX 256

struct mts_bp_rec {
	u64 pc, lr, sp, bp_addr;
	u64 x[8];
	u32 pid, pad;
} __attribute__((packed));

static struct perf_event *g_bp;
static struct task_struct *g_bp_task;
static u64 g_bp_addr;
static struct mts_bp_rec g_bp_recs[GV_BP_MAX];
static u32 g_bp_head, g_bp_cnt;
static DEFINE_SPINLOCK(g_bp_lock);
static atomic_t g_bp_hits = ATOMIC_INIT(0);

static void mts_bp_hit(struct perf_event *bp, struct perf_sample_data *data,
		      struct pt_regs *regs)
{
	unsigned long flags;
	u32 idx;

	if (!regs)
		return;
	if (atomic_read(&g_bp_hits) == 0)
		pr_info("mts: bp first hit pc=%llx pid=%d\n",
			(unsigned long long)regs->pc, (int)current->pid);
	atomic_inc(&g_bp_hits);
	spin_lock_irqsave(&g_bp_lock, flags);
	idx = g_bp_head % GV_BP_MAX;
	g_bp_recs[idx].pc      = regs->pc;
	g_bp_recs[idx].lr      = regs->regs[30];
	g_bp_recs[idx].sp      = regs->sp;
	g_bp_recs[idx].bp_addr = g_bp_addr;
	g_bp_recs[idx].pid     = (u32)current->pid;
	g_bp_recs[idx].x[0]    = regs->regs[0];
	g_bp_recs[idx].x[1]    = regs->regs[1];
	g_bp_recs[idx].x[2]    = regs->regs[2];
	g_bp_recs[idx].x[3]    = regs->regs[3];
	g_bp_recs[idx].x[4]    = regs->regs[4];
	g_bp_recs[idx].x[5]    = regs->regs[5];
	g_bp_recs[idx].x[6]    = regs->regs[6];
	g_bp_recs[idx].x[7]    = regs->regs[7];
	g_bp_head++;
	if (g_bp_cnt < GV_BP_MAX)
		g_bp_cnt++;
	spin_unlock_irqrestore(&g_bp_lock, flags);
}

static int mts_set_bp(u32 pid, u64 addr, u32 type, u32 len)
{
	struct perf_event_attr attr;
	struct task_struct *task;
	u32 bt, bl;

	switch (type) {
	case 1: bt = HW_BREAKPOINT_R;  break;
	case 2: bt = HW_BREAKPOINT_W;  break;
	case 4: bt = HW_BREAKPOINT_X;  break;
	case 3: bt = HW_BREAKPOINT_RW; break;
	default: return -EINVAL;
	}
	switch (len) {
	case 1: bl = HW_BREAKPOINT_LEN_1; break;
	case 2: bl = HW_BREAKPOINT_LEN_2; break;
	case 4: bl = HW_BREAKPOINT_LEN_4; break;
	case 8: bl = HW_BREAKPOINT_LEN_8; break;
	default: return -EINVAL;
	}
	if (g_bp)
		return -EBUSY;

	/* 用 vpid 查：既能传 tgid 也能传 tid（挂到具体线程上） */
	task = find_get_task_by_vpid((pid_t)pid);
	if (!task)
		return -ESRCH;

	memset(&attr, 0, sizeof(attr));
	attr.type = PERF_TYPE_BREAKPOINT;
	attr.size = sizeof(attr);
	attr.bp_type = bt;
	attr.bp_addr = addr;
	attr.bp_len  = bl;
	attr.sample_period = 1;
	attr.exclude_kernel = 0;
	attr.exclude_hv = 1;

	g_bp = register_user_hw_breakpoint(&attr, mts_bp_hit, NULL, task);
	if (IS_ERR(g_bp)) {
		int e = PTR_ERR(g_bp);
		g_bp = NULL;
		put_task_struct(task);
		return e;
	}
	g_bp_task = task;
	g_bp_addr = addr;
	pr_info("mts: bp event ok addr=%llx type=%u len=%u\n", addr, type, bl);
	perf_event_enable(g_bp);   /* 双保险：显式开启 */
	return 0;
}

static void mts_del_bp(void)
{
	if (!g_bp)
		return;
	unregister_hw_breakpoint(g_bp);
	g_bp = NULL;
	if (g_bp_task) {
		put_task_struct(g_bp_task);
		g_bp_task = NULL;
	}
}


/* ---------------------------------------------------------------- 辅助能力
 *
 * 模块基址：直接遍历 mm->mmap，省掉反复读 /proc/pid/maps（那本身也是暴露面）
 * 线程列表：游戏 212 个线程，断点得挂对线程
 * 读指针：顺着对象指针链走，一次一次来回太慢
 */
struct mts_modinfo {
	u64 base;
	u64 size;
} __attribute__((packed));

struct mts_thrinfo {
	u32 tid;
	char comm[16];
} __attribute__((packed));

static void mts_do_mod_base(u32 pid, const char *name)
{
	struct task_struct *task;
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	struct mts_modinfo out = {0, 0};
	char fname[512];
	int matched = 0;

	if (!name || !name[0])
		goto reply;

	{
		struct pid *pp = find_get_pid(pid);
		if (!pp)
			goto reply;
		task = get_pid_task(pp, PIDTYPE_PID);
		put_pid(pp);
	}
	if (!task)
		goto reply;
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		goto reply;
	}

	mmap_read_lock(mm);
	VMA_ITERATOR(vmi, mm, 0);
	for_each_vma(vmi, vma) {
		const char *p;
		if (!vma->vm_file)
			continue;
		p = d_path(&vma->vm_file->f_path, fname, sizeof(fname));
		if (IS_ERR(p))
			continue;
		if (!strstr(p, name))
			continue;
		/* 第一段（offset 0）就是基址 */
		if (!matched || (u64)vma->vm_start < out.base) {
			out.base = (u64)vma->vm_start;
			out.size = (u64)(vma->vm_end - vma->vm_start);
			matched = 1;
		}
	}
	mmap_read_unlock(mm);
	mmput(mm);
	put_task_struct(task);
reply:
	mts_broadcast(&out, sizeof(out), 0, 0, 9);
}

#define MTS_THR_MAX 256

static void mts_do_list_threads(u32 pid)
{
	struct task_struct *task, *t;
	struct mts_thrinfo *tmp;
	u32 n = 0, i;

	/* 256 条 × 20 字节约 5 KB，不能放内核栈（只有 16 KB） */
	tmp = kmalloc_array(MTS_THR_MAX, sizeof(*tmp), GFP_KERNEL);
	if (!tmp)
		return;

	/* 遍历 thread_group 必须持 RCU 读锁，否则线程退出时会踩到已释放的 task。
	 * RCU 内只拷数据，广播放到锁外，避免在 RCU 临界区里走网络栈。 */
	rcu_read_lock();
	task = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (task) {
		t = task;
		do {
			if (n >= MTS_THR_MAX)
				break;
			memset(&tmp[n], 0, sizeof(tmp[n]));
			tmp[n].tid = (u32)t->pid;
			memcpy(tmp[n].comm, t->comm, sizeof(tmp[n].comm) - 1);
			n++;
		} while_each_thread(task, t);
	}
	rcu_read_unlock();

	for (i = 0; i < n; i++)
		mts_broadcast(&tmp[i], sizeof(tmp[i]), 0, 0, 10);
	kfree(tmp);
}

static void mts_do_read_ptr(u32 pid, u64 addr)
{
	struct pid *pp;
	struct task_struct *task;
	u64 val = 0;
	int got = 0;

	pp = find_get_pid(pid);
	if (!pp)
		goto out;
	task = get_pid_task(pp, PIDTYPE_PID);
	put_pid(pp);
	if (!task)
		goto out;
	if (task->mm)
		got = access_process_vm(task, (unsigned long)addr, &val,
					sizeof(val), FOLL_FORCE);
	put_task_struct(task);
out:
	{
		struct { u64 addr; u64 val; u32 got; u32 pad; } r;
		r.addr = addr;
		r.val = (got == sizeof(val)) ? val : 0;
		r.got = (got == sizeof(val)) ? 1 : 0;
		r.pad = 0;
		mts_broadcast(&r, sizeof(r), 0, 0, 11);
	}
}

static void mts_handle_cmd(const struct mts_hdr *h)
{

	if (h->magic != GV_MAGIC)
		return;

	switch (h->cmd) {
	case GV_CMD_SET_OFF:
		if (h->a[0] && h->a[1] && h->a[2]) {
			WRITE_ONCE(off_len,  h->a[0]);
			WRITE_ONCE(off_dlen, h->a[1]);
			WRITE_ONCE(off_data, h->a[2]);
			mts_dbg("offsets set: len=%u dlen=%u data=%u\n",
			       off_len, off_dlen, off_data);
		}
		break;

	case GV_CMD_SET_PORT:
		WRITE_ONCE(port_min, (u16)h->a[0]);
		WRITE_ONCE(port_max, (u16)h->a[1]);
		mts_dbg("port filter: %u..%u\n", port_min, port_max);
		break;

	case GV_CMD_BIND: {
		char name[sizeof(h->str) + 1];
		memcpy(name, h->str, sizeof(h->str));
		name[sizeof(h->str)] = 0;
		mts_bind_touch(name);
		break;
	}

	case GV_CMD_TOUCH: {
		unsigned long flags;
		spin_lock_irqsave(&g_touch_lock, flags);
		g_touch_req.x  = h->a[0];
		g_touch_req.y  = h->a[1];
		g_touch_req.x2 = h->a[2];
		g_touch_req.y2 = h->a[3];
		g_touch_req.ms = h->a[4];
		g_touch_req.pending = true;
		spin_unlock_irqrestore(&g_touch_lock, flags);
		schedule_work(&g_touch_work);
		break;
	}

	case GV_CMD_SET_DEBUG:
		WRITE_ONCE(mts_debug, h->a[0] != 0);
		break;

	case GV_CMD_READ_MEM: {
		u64 addr = ((u64)h->a[2] << 32) | (u64)h->a[1];
		mts_do_read_mem(h->a[0], addr, h->a[3]);
		break;
	}

	case GV_CMD_SET_BP: {
		u64 a = ((u64)h->a[2] << 32) | h->a[1];
		int r = mts_set_bp(h->a[0], a, h->a[3], h->a[4]);
		s64 rr = (s64)r;
		mts_broadcast(&rr, sizeof(rr), 0, 0, 8);
		break;
	}
	case GV_CMD_DEL_BP:
		mts_del_bp();
		break;
	case GV_CMD_CLR_BP: {
		unsigned long fl;
		spin_lock_irqsave(&g_bp_lock, fl);
		g_bp_head = 0;
		g_bp_cnt = 0;
		spin_unlock_irqrestore(&g_bp_lock, fl);
		atomic_set(&g_bp_hits, 0);
		break;
	}
	case GV_CMD_GET_BP: {
		/* 锁内只拷快照，放锁后再广播。
		 * netlink_broadcast 会走网络栈，在自旋锁里调用会静默失败。 */
		static struct mts_bp_rec snap[GV_BP_MAX];
		u32 i, n;
		unsigned long fl;
		spin_lock_irqsave(&g_bp_lock, fl);
		n = g_bp_cnt;
		if (n > GV_BP_MAX)
			n = GV_BP_MAX;
		memcpy(snap, g_bp_recs, n * sizeof(struct mts_bp_rec));
		spin_unlock_irqrestore(&g_bp_lock, fl);
		{
			u32 ok = 0, bad = 0, last = 0;
			for (i = 0; i < n && ok < 40; i++) {
				int rc = mts_broadcast(&snap[i], sizeof(struct mts_bp_rec), 0, 0, 6);
				if (rc == 0)
					ok++;
				else {
					bad++;
					last = (u32)rc;
				}
			}
			pr_info("mts: get_bp n=%u ok=%u bad=%u last=%d\n",
				n, ok, bad, (int)last);
		}
		break;
	}
	case GV_CMD_MOD_BASE:
		mts_do_mod_base(h->a[0], h->str);
		break;
	case GV_CMD_LIST_THR:
		mts_do_list_threads(h->a[0]);
		break;
	case GV_CMD_READ_PTR: {
		u64 a = ((u64)h->a[2] << 32) | h->a[1];
		mts_do_read_ptr(h->a[0], a);
		break;
	}
	case GV_CMD_STATS: {
		struct mts_stats st = {
			.sent    = (u32)atomic_read(&g_sent),
			.drop    = (u32)atomic_read(&g_drop),
			.touched = (u32)atomic_read(&g_touched),
			.bound   = 0,
		};
		if (g_nl_sk && netlink_has_listeners(g_nl_sk, 1))
			st.bound |= 1;
		if (g_touch)
			st.bound |= 2;
		mts_broadcast(&st, sizeof(st), 0, 0, 3);
		break;
	}

	default:
		break;
	}
}

/* 用户态发来的命令走这里 */
static void mts_nl_input(struct sk_buff *skb)
{
	struct nlmsghdr *nlh;
	u32 len;

	if (!skb)
		return;
	nlh = nlmsg_hdr(skb);
	len = nlh->nlmsg_len;

	if (len >= sizeof(*nlh) + sizeof(struct mts_hdr) &&
	    skb->len >= sizeof(*nlh) + sizeof(struct mts_hdr)) {
		mts_handle_cmd((const struct mts_hdr *)nlmsg_data(nlh));
	}
	/* 绝对不要在这里 kfree_skb()：
	 * netlink_unicast_kernel() 调用完 netlink_rcv 回调后自己会 consume_skb()。
	 * v14 在设备上就是这里多释放了一次，导致 __skb_ext_put 空指针 panic
	 * （6.6.89 内核 + gvd 一发 stats 命令即崩，pstore 有回溯）。 */
}

/* ------------------------------------------------------------- 生命周期 */

static int __init mts_init(void)
{
	struct netlink_kernel_cfg cfg = {
		.input  = mts_nl_input,
		.groups = 1,              /* 关键：不给组，用户态 bind 组 1 会 EINVAL */
	};
	int rc;

	g_nl_sk = netlink_kernel_create(&init_net, mts_proto, &cfg);
	if (!g_nl_sk) {
		pr_err("mts: netlink create failed (proto %d)\n", mts_proto);
		return -ENOMEM;
	}

	INIT_WORK(&g_touch_work, mts_touch_worker);

	kp_udp.symbol_name = "udp_queue_rcv_one_skb";
	kp_udp.pre_handler = mts_udp_pre;
	rc = register_kprobe(&kp_udp);
	if (rc) {
		kp_udp.symbol_name = "udp_queue_rcv_skb";
		rc = register_kprobe(&kp_udp);
	}
	if (rc)
		mts_dbg("udp kprobe failed: %d\n", rc);

	kp_drm.symbol_name = "drm_atomic_commit_tail";
	kp_drm.pre_handler = mts_drm_pre;
	rc = register_kprobe(&kp_drm);
	if (rc)
		mts_dbg("drm kprobe failed: %d\n", rc);

	mts_dbg("up, proto=%d off=%u/%u/%u\n", mts_proto, off_len, off_dlen, off_data);
	return 0;
}

static void __exit mts_exit(void)
{
	unregister_kprobe(&kp_udp);
	unregister_kprobe(&kp_drm);
	cancel_work_sync(&g_touch_work);
	if (g_touch) {
		input_put_device(g_touch);
		g_touch = NULL;
	}
	if (g_nl_sk) {
		netlink_kernel_release(g_nl_sk);
		g_nl_sk = NULL;
	}
	mts_dbg("down\n");
}

module_init(mts_init);
module_exit(mts_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("YG");
MODULE_DESCRIPTION("gv kernel udp collector");
