/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/* Shared between the eBPF program and the userspace CLI. */
#ifndef EBPF_SYSCALL_TRACER_H
#define EBPF_SYSCALL_TRACER_H

#include <linux/types.h>

#define COMM_LEN     16
#define PATH_LEN     256
#define ARG_LEN      32
#define NARGS        3
#define MAX_CGROUPS  32

enum ev_type {
	EV_NONE    = 0,
	EV_EXEC    = 1, /* execve, execveat           */
	EV_OPEN    = 2, /* openat, openat2            */
	EV_UNLINK  = 3, /* unlinkat                   */
	EV_CONNECT = 4, /* connect                    */
	EV_BIND    = 5, /* bind                       */
	EV_ACCEPT  = 6, /* accept, accept4 (on exit)  */
	EV_MAX
};

struct event {
	__u64 ts_ns;            /* CLOCK_MONOTONIC */
	__u64 cgid;             /* cgroup v2 id of the calling task */
	__u32 pid;              /* tgid */
	__u32 tid;
	__u32 uid;
	__u32 type;             /* enum ev_type */
	__u32 flags;            /* open flags / execveat flags / unlinkat flags */
	__u16 family;           /* AF_INET / AF_INET6 / AF_UNIX */
	__u16 port;             /* host byte order */
	__u8  addr[16];
	char  comm[COMM_LEN];
	char  path[PATH_LEN];   /* filename, or AF_UNIX socket path */
	char  args[NARGS][ARG_LEN]; /* argv[1..3] for exec */
};

#endif
