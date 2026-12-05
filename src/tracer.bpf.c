// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * ebpf-syscall-tracer - kernel side.
 *
 * Uses the stable syscalls:* tracepoints, so no vmlinux.h / CO-RE is needed
 * and no tracee is ever stopped or ptrace-attached.
 */
#include <linux/bpf.h>
#include <linux/types.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "tracer.h"

#define AF_UNIX  1
#define AF_INET  2
#define AF_INET6 10

char LICENSE[] SEC("license") = "Dual MIT/GPL";

/* Set by userspace before load (read-only afterwards). */
const volatile __u32 self_tgid = 0; /* never trace ourselves      */
const volatile __u32 ncgroups  = 0; /* 0 = trace everything       */
const volatile __u32 type_mask = 0; /* bit (1 << enum ev_type)    */

/* Layout of the syscalls:sys_enter_* / sys_exit_* tracepoint records. */
struct sys_enter_ctx {
	unsigned long long common;
	long id;
	unsigned long args[6];
};

struct sys_exit_ctx {
	unsigned long long common;
	long id;
	long ret;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__uint(max_entries, MAX_CGROUPS);
	__type(key, __u32);
	__type(value, __u32);
} cgroup_filter SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps"); /* [0] = events dropped because the ring buffer was full */

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, __u64);
} accept_args SEC(".maps");

struct sockaddr_in_min {
	__u16 family;
	__u16 port;
	__u32 addr;
};

struct sockaddr_in6_min {
	__u16 family;
	__u16 port;
	__u32 flowinfo;
	__u8  addr[16];
};

static __always_inline bool wanted(__u32 type)
{
	if (!(type_mask & (1U << type)))
		return false;
	if ((__u32)(bpf_get_current_pid_tgid() >> 32) == self_tgid)
		return false;
	if (ncgroups) {
		bool ok = false;
#pragma unroll
		for (int i = 0; i < MAX_CGROUPS; i++) {
			if (i >= ncgroups)
				break;
			if (bpf_current_task_under_cgroup(&cgroup_filter, i) == 1) {
				ok = true;
				break;
			}
		}
		if (!ok)
			return false;
	}
	return true;
}

static __always_inline struct event *reserve(__u32 type)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e) {
		__u32 k = 0;
		__u64 *d = bpf_map_lookup_elem(&stats, &k);

		if (d)
			__sync_fetch_and_add(d, 1);
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	__u64 id = bpf_get_current_pid_tgid();

	e->ts_ns = bpf_ktime_get_ns();
	e->cgid  = bpf_get_current_cgroup_id();
	e->pid   = id >> 32;
	e->tid   = (__u32)id;
	e->uid   = (__u32)bpf_get_current_uid_gid();
	e->type  = type;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	return e;
}

static __always_inline void fill_sockaddr(struct event *e, const void *uaddr)
{
	__u16 fam = 0;

	if (!uaddr || bpf_probe_read_user(&fam, sizeof(fam), uaddr))
		return;
	e->family = fam;
	if (fam == AF_INET) {
		struct sockaddr_in_min sa = {};

		if (bpf_probe_read_user(&sa, sizeof(sa), uaddr))
			return;
		e->port = bpf_ntohs(sa.port);
		__builtin_memcpy(e->addr, &sa.addr, 4);
	} else if (fam == AF_INET6) {
		struct sockaddr_in6_min sa = {};

		if (bpf_probe_read_user(&sa, sizeof(sa), uaddr))
			return;
		e->port = bpf_ntohs(sa.port);
		__builtin_memcpy(e->addr, sa.addr, 16);
	} else if (fam == AF_UNIX) {
		bpf_probe_read_user_str(e->path, 108, (const char *)uaddr + 2);
	}
}

/* ---------------------------------------------------------------- exec */

static __always_inline int do_exec(const char *fn, const char *const *argv, __u32 flags)
{
	if (!wanted(EV_EXEC))
		return 0;
	struct event *e = reserve(EV_EXEC);

	if (!e)
		return 0;
	e->flags = flags;
	if (fn)
		bpf_probe_read_user_str(e->path, sizeof(e->path), fn);
	if (argv) {
#pragma unroll
		for (int i = 1; i <= NARGS; i++) {
			const char *a = NULL;

			if (bpf_probe_read_user(&a, sizeof(a), &argv[i]) || !a)
				break;
			bpf_probe_read_user_str(e->args[i - 1], ARG_LEN, a);
		}
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int tp_execve(struct sys_enter_ctx *c)
{
	return do_exec((const char *)c->args[0], (const char *const *)c->args[1], 0);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int tp_execveat(struct sys_enter_ctx *c)
{
	return do_exec((const char *)c->args[1], (const char *const *)c->args[2],
		       (__u32)c->args[4]);
}

/* ---------------------------------------------------------------- files */

static __always_inline int do_path(__u32 type, const char *path, __u32 flags)
{
	if (!wanted(type))
		return 0;
	struct event *e = reserve(type);

	if (!e)
		return 0;
	e->flags = flags;
	if (path)
		bpf_probe_read_user_str(e->path, sizeof(e->path), path);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tp_openat(struct sys_enter_ctx *c)
{
	return do_path(EV_OPEN, (const char *)c->args[1], (__u32)c->args[2]);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int tp_openat2(struct sys_enter_ctx *c)
{
	__u64 flags = 0;
	const void *how = (const void *)c->args[2];

	if (how)
		bpf_probe_read_user(&flags, sizeof(flags), how); /* open_how.flags */
	return do_path(EV_OPEN, (const char *)c->args[1], (__u32)flags);
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int tp_unlinkat(struct sys_enter_ctx *c)
{
	return do_path(EV_UNLINK, (const char *)c->args[1], (__u32)c->args[2]);
}

/* -------------------------------------------------------------- network */

static __always_inline int do_sock(__u32 type, const void *uaddr)
{
	if (!wanted(type))
		return 0;
	struct event *e = reserve(type);

	if (!e)
		return 0;
	fill_sockaddr(e, uaddr);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int tp_connect(struct sys_enter_ctx *c)
{
	return do_sock(EV_CONNECT, (const void *)c->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_bind")
int tp_bind(struct sys_enter_ctx *c)
{
	return do_sock(EV_BIND, (const void *)c->args[1]);
}

/* accept() returns the peer address through a pointer: read it on exit. */
static __always_inline int accept_enter(unsigned long uaddr)
{
	if (!wanted(EV_ACCEPT))
		return 0;
	__u64 key = bpf_get_current_pid_tgid();
	__u64 val = uaddr;

	bpf_map_update_elem(&accept_args, &key, &val, BPF_ANY);
	return 0;
}

static __always_inline int accept_exit(long ret)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u64 *uaddr = bpf_map_lookup_elem(&accept_args, &key);

	if (!uaddr)
		return 0;
	__u64 addr = *uaddr;

	bpf_map_delete_elem(&accept_args, &key);
	if (ret < 0)
		return 0;
	struct event *e = reserve(EV_ACCEPT);

	if (!e)
		return 0;
	fill_sockaddr(e, (const void *)addr);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_accept4")
int tp_accept4_enter(struct sys_enter_ctx *c) { return accept_enter(c->args[1]); }

SEC("tracepoint/syscalls/sys_exit_accept4")
int tp_accept4_exit(struct sys_exit_ctx *c) { return accept_exit(c->ret); }

SEC("tracepoint/syscalls/sys_enter_accept")
int tp_accept_enter(struct sys_enter_ctx *c) { return accept_enter(c->args[1]); }

SEC("tracepoint/syscalls/sys_exit_accept")
int tp_accept_exit(struct sys_exit_ctx *c) { return accept_exit(c->ret); }
