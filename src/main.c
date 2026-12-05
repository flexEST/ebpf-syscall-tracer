// SPDX-License-Identifier: MIT
/*
 * ebpf-syscall-tracer - userspace CLI.
 */
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "anomaly.h"
#include "cgroup.h"
#include "flame.h"
#include "tracer.h"
#include "tracer.skel.h"
#include "util.h"

#define VERSION "0.1.0"

static const char *syscall_names[EV_MAX] = {
	"?", "execve", "open", "unlink", "connect", "bind", "accept"
};
static const char *frame_names[EV_MAX] = {
	"?", "exec", "open", "unlink", "connect", "bind", "accept"
};

struct options {
	int json, quiet, verbose, anomaly;
	unsigned duration;
	unsigned type_mask;
	const char *svg_path, *folded_path, *alerts_path;
	const char *cgroups[MAX_CGROUPS];
	const char *containers[MAX_CGROUPS];
	int ncg, ncont;
	struct anomaly_cfg acfg;
};

struct summary_ent {
	uint64_t cgid;
	uint64_t cnt[EV_MAX];
};

static volatile sig_atomic_t stop_flag;
static struct options opt;
static struct flame *flame;
static struct anomaly *anom;
static FILE *alerts_fp;
static uint64_t boot_off_ns; /* REALTIME - MONOTONIC */
static uint64_t total_events;
static struct ht sum_idx;
static struct summary_ent *sums;
static size_t nsums, capsums;

static void on_signal(int sig) { stop_flag = 1; }

static int libbpf_print(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	if (lvl == LIBBPF_DEBUG && !opt.verbose)
		return 0;
	return vfprintf(stderr, fmt, ap);
}

static void usage(FILE *o, const char *prog)
{
	fprintf(o,
"ebpf-syscall-tracer %s - trace file, network and execve syscalls per cgroup/container\n\n"
"Usage: %s [options]\n\n"
"Scope:\n"
"  -c, --cgroup PATH        only trace this cgroup v2 (and children); repeatable\n"
"  -C, --container ID|NAME  only trace this container (docker/podman/containerd id\n"
"                           prefix, or name via docker/podman inspect); repeatable\n"
"  -t, --trace LIST         comma list: exec,file,net,open,unlink,connect,bind,accept\n"
"                           (default: exec,file,net)\n"
"  -d, --duration SEC       stop after SEC seconds (default: until Ctrl-C)\n\n"
"Output:\n"
"  -j, --json               JSON lines instead of text\n"
"  -q, --quiet              do not print individual events (alerts still print)\n"
"  -F, --flamegraph FILE    write an SVG flamegraph on exit\n"
"      --folded FILE        write folded stacks (flamegraph.pl compatible) on exit\n"
"      --alerts FILE        append alerts to FILE as JSON lines\n\n"
"Anomaly detection (on by default):\n"
"      --no-anomaly         disable\n"
"      --learn SEC          per-cgroup learning window before alerting (default 30)\n"
"      --sigma K            rate-spike threshold in std-devs (default 4)\n"
"      --min-rate N         ignore spikes below N events/s (default 50)\n"
"      --cooldown SEC       suppress identical alerts for SEC seconds (default 60)\n\n"
"Misc:\n"
"  -v, --verbose            libbpf debug output\n"
"  -V, --version\n"
"  -h, --help\n\n"
"Needs root (or CAP_BPF+CAP_PERFMON) and a kernel >= 5.8 with BPF ring buffers.\n",
		VERSION, prog);
}

static unsigned parse_types(const char *list)
{
	char *copy = strdup(list), *save = NULL, *tok;
	unsigned m = 0;

	for (tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		if (!strcmp(tok, "exec") || !strcmp(tok, "execve")) m |= 1u << EV_EXEC;
		else if (!strcmp(tok, "file"))    m |= (1u << EV_OPEN) | (1u << EV_UNLINK);
		else if (!strcmp(tok, "open"))    m |= 1u << EV_OPEN;
		else if (!strcmp(tok, "unlink"))  m |= 1u << EV_UNLINK;
		else if (!strcmp(tok, "net"))     m |= (1u << EV_CONNECT) | (1u << EV_BIND) | (1u << EV_ACCEPT);
		else if (!strcmp(tok, "connect")) m |= 1u << EV_CONNECT;
		else if (!strcmp(tok, "bind"))    m |= 1u << EV_BIND;
		else if (!strcmp(tok, "accept"))  m |= 1u << EV_ACCEPT;
		else if (!strcmp(tok, "all"))     m |= 0xffu & ~1u;
		else {
			fprintf(stderr, "unknown trace class '%s'\n", tok);
			free(copy);
			return 0;
		}
	}
	free(copy);
	return m;
}

static int parse_args(int argc, char **argv)
{
	static const struct option lo[] = {
		{ "cgroup", 1, 0, 'c' }, { "container", 1, 0, 'C' }, { "trace", 1, 0, 't' },
		{ "duration", 1, 0, 'd' }, { "json", 0, 0, 'j' }, { "quiet", 0, 0, 'q' },
		{ "flamegraph", 1, 0, 'F' }, { "folded", 1, 0, 1000 }, { "alerts", 1, 0, 1001 },
		{ "no-anomaly", 0, 0, 1002 }, { "learn", 1, 0, 1003 }, { "sigma", 1, 0, 1004 },
		{ "min-rate", 1, 0, 1005 }, { "cooldown", 1, 0, 1006 }, { "verbose", 0, 0, 'v' },
		{ "version", 0, 0, 'V' }, { "help", 0, 0, 'h' }, { 0, 0, 0, 0 }
	};
	int c;

	opt.anomaly = 1;
	opt.type_mask = parse_types("exec,file,net");
	opt.acfg = (struct anomaly_cfg){ .learn_sec = 30, .sigma = 4, .min_rate = 50, .cooldown_sec = 60 };

	while ((c = getopt_long(argc, argv, "c:C:t:d:jqF:vVh", lo, NULL)) != -1) {
		switch (c) {
		case 'c':
			if (opt.ncg >= MAX_CGROUPS) { fprintf(stderr, "too many targets\n"); return -1; }
			opt.cgroups[opt.ncg++] = optarg;
			break;
		case 'C':
			if (opt.ncont >= MAX_CGROUPS) { fprintf(stderr, "too many targets\n"); return -1; }
			opt.containers[opt.ncont++] = optarg;
			break;
		case 't':
			opt.type_mask = parse_types(optarg);
			if (!opt.type_mask)
				return -1;
			break;
		case 'd': opt.duration = (unsigned)strtoul(optarg, NULL, 10); break;
		case 'j': opt.json = 1; break;
		case 'q': opt.quiet = 1; break;
		case 'F': opt.svg_path = optarg; break;
		case 1000: opt.folded_path = optarg; break;
		case 1001: opt.alerts_path = optarg; break;
		case 1002: opt.anomaly = 0; break;
		case 1003: opt.acfg.learn_sec = atof(optarg); break;
		case 1004: opt.acfg.sigma = atof(optarg); break;
		case 1005: opt.acfg.min_rate = (unsigned)strtoul(optarg, NULL, 10); break;
		case 1006: opt.acfg.cooldown_sec = (unsigned)strtoul(optarg, NULL, 10); break;
		case 'v': opt.verbose = 1; break;
		case 'V': printf("ebpf-syscall-tracer %s\n", VERSION); exit(0);
		case 'h': usage(stdout, argv[0]); exit(0);
		default: usage(stderr, argv[0]); return -1;
		}
	}
	return 0;
}

/* ------------------------------------------------------------ formatting */

static void fmt_time(uint64_t ts_ns, int iso, char *out, size_t n)
{
	uint64_t wall = boot_off_ns + ts_ns;
	time_t s = wall / 1000000000ULL;
	unsigned us = (wall % 1000000000ULL) / 1000;
	struct tm tm;

	if (iso) {
		gmtime_r(&s, &tm);
		snprintf(out, n, "%04d-%02d-%02dT%02d:%02d:%02d.%06uZ", tm.tm_year + 1900,
			 tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, us);
	} else {
		localtime_r(&s, &tm);
		snprintf(out, n, "%02d:%02d:%02d.%06u", tm.tm_hour, tm.tm_min, tm.tm_sec, us);
	}
}

static const char *fam_name(uint16_t f)
{
	return f == AF_INET ? "ipv4" : f == AF_INET6 ? "ipv6" : f == AF_UNIX ? "unix" : "?";
}

static void fmt_endpoint(const struct event *e, char *out, size_t n)
{
	char a[64];

	if (e->family == AF_INET || e->family == AF_INET6) {
		inet_ntop(e->family, e->addr, a, sizeof(a));
		if (e->family == AF_INET6)
			snprintf(out, n, "[%s]:%u", a, e->port);
		else
			snprintf(out, n, "%s:%u", a, e->port);
	} else if (e->family == AF_UNIX) {
		snprintf(out, n, "unix:%s", e->path);
	} else {
		snprintf(out, n, "(unknown)");
	}
}

static void fmt_open_flags(uint32_t fl, char *out, size_t n)
{
	const char *acc[] = { "O_RDONLY", "O_WRONLY", "O_RDWR", "O_RDWR?" };
	size_t o = snprintf(out, n, "%s", acc[fl & 3]);

	if (fl & 0100)   o += snprintf(out + o, n - o, "|O_CREAT");
	if (fl & 01000)  o += snprintf(out + o, n - o, "|O_TRUNC");
	if (fl & 02000)  o += snprintf(out + o, n - o, "|O_APPEND");
}

static void join_args(const struct event *e, char *out, size_t n)
{
	size_t o = 0;

	out[0] = 0;
	for (int i = 0; i < NARGS; i++) {
		if (!e->args[i][0])
			break;
		o += snprintf(out + o, n - o, "%s%s", i ? " " : "", e->args[i]);
		if (o >= n)
			break;
	}
}

static void print_event(const char *label, const struct event *e)
{
	char ts[48], detail[PATH_LEN + 160], tmp[256], fl[64];
	const char *sc = syscall_names[e->type < EV_MAX ? e->type : 0];

	if (opt.json) {
		char esc[2 * PATH_LEN + 16];

		fmt_time(e->ts_ns, 1, ts, sizeof(ts));
		printf("{\"ts\":\"%s\",\"type\":\"event\",\"syscall\":\"%s\",\"container\":\"", ts, sc);
		json_escape(stdout, label);
		printf("\",\"cgroup_id\":%llu,\"pid\":%u,\"tid\":%u,\"uid\":%u,\"comm\":\"",
		       (unsigned long long)e->cgid, e->pid, e->tid, e->uid);
		json_escape(stdout, e->comm);
		printf("\"");
		switch (e->type) {
		case EV_EXEC:
			json_escape_buf(esc, sizeof(esc), e->path);
			printf(",\"path\":\"%s\",\"args\":[", esc);
			for (int i = 0; i < NARGS && e->args[i][0]; i++) {
				json_escape_buf(esc, sizeof(esc), e->args[i]);
				printf("%s\"%s\"", i ? "," : "", esc);
			}
			printf("]");
			break;
		case EV_OPEN:
			fmt_open_flags(e->flags, fl, sizeof(fl));
			json_escape_buf(esc, sizeof(esc), e->path);
			printf(",\"path\":\"%s\",\"flags\":%u,\"flags_str\":\"%s\"", esc, e->flags, fl);
			break;
		case EV_UNLINK:
			json_escape_buf(esc, sizeof(esc), e->path);
			printf(",\"path\":\"%s\"", esc);
			break;
		default:
			printf(",\"family\":\"%s\"", fam_name(e->family));
			if (e->family == AF_UNIX) {
				json_escape_buf(esc, sizeof(esc), e->path);
				printf(",\"path\":\"%s\"", esc);
			} else if (e->family == AF_INET || e->family == AF_INET6) {
				inet_ntop(e->family, e->addr, tmp, sizeof(tmp));
				printf(",\"addr\":\"%s\",\"port\":%u", tmp, e->port);
			}
		}
		printf("}\n");
		return;
	}

	fmt_time(e->ts_ns, 0, ts, sizeof(ts));
	switch (e->type) {
	case EV_EXEC:
		join_args(e, tmp, sizeof(tmp));
		snprintf(detail, sizeof(detail), "%s%s%s", e->path[0] ? e->path : "(fd)",
			 tmp[0] ? " " : "", tmp);
		break;
	case EV_OPEN:
		fmt_open_flags(e->flags, fl, sizeof(fl));
		snprintf(detail, sizeof(detail), "%s [%s]", e->path, fl);
		break;
	case EV_UNLINK:
		snprintf(detail, sizeof(detail), "%s", e->path);
		break;
	default:
		fmt_endpoint(e, detail, sizeof(detail));
	}
	printf("%s %-22s %-15s %6u %5u %-8s %s\n", ts, label, e->comm, e->pid, e->uid, sc, detail);
}

/* ------------------------------------------------------------- flamegraph */

static void flame_record(const char *label, const struct event *e)
{
	const char *fr[10];
	char ep[96], norm[PATH_LEN], comps[4][PATH_LEN], rest[PATH_LEN];
	int n = 0;

	fr[n++] = label;
	fr[n++] = e->comm;
	fr[n++] = frame_names[e->type < EV_MAX ? e->type : 0];

	switch (e->type) {
	case EV_EXEC:
		fr[n++] = e->path[0] ? e->path : "(fd)";
		break;
	case EV_OPEN:
	case EV_UNLINK: {
		const char *p = e->path;
		int nc = 0;

		rest[0] = 0;
		while (*p) {
			const char *s;
			size_t len;

			while (*p == '/')
				p++;
			if (!*p)
				break;
			s = p;
			while (*p && *p != '/')
				p++;
			len = p - s;
			if (len >= PATH_LEN)
				len = PATH_LEN - 1;
			if (nc < 3) {
				memcpy(comps[nc], s, len);
				comps[nc][len] = 0;
				nc++;
			} else {
				snprintf(norm, sizeof(norm), "%s%s%.*s", rest, rest[0] ? "/" : "",
					 (int)len, s);
				snprintf(rest, sizeof(rest), "%s", norm);
			}
		}
		if (nc >= 2 && !strcmp(comps[0], "proc") && comps[1][0] &&
		    strspn(comps[1], "0123456789") == strlen(comps[1]))
			strcpy(comps[1], "<pid>");
		if (!nc)
			fr[n++] = e->path[0] ? e->path : "(empty)";
		for (int i = 0; i < nc; i++)
			fr[n++] = comps[i];
		if (rest[0])
			fr[n++] = rest;
		break;
	}
	default:
		if (e->family == AF_UNIX) {
			fr[n++] = "unix";
			fr[n++] = e->path[0] ? e->path : "(abstract)";
		} else {
			char a[64];

			if (e->family == AF_INET || e->family == AF_INET6)
				inet_ntop(e->family, e->addr, a, sizeof(a));
			else
				snprintf(a, sizeof(a), "(unknown)");
			fr[n++] = strcpy(norm, a);
			snprintf(ep, sizeof(ep), ":%u", e->port);
			fr[n++] = ep;
		}
	}
	flame_add(flame, fr, n);
}

/* -------------------------------------------------------------- summaries */

static void summary_record(const struct event *e)
{
	int created = 0;
	struct ht_ent *h = ht_insert(&sum_idx, e->cgid, &created);

	if (!h)
		return;
	if (created) {
		if (nsums == capsums) {
			size_t nc = capsums ? capsums * 2 : 32;
			struct summary_ent *ns = realloc(sums, nc * sizeof(*ns));

			if (!ns) {
				h->val = 0;
				return;
			}
			sums = ns;
			capsums = nc;
		}
		memset(&sums[nsums], 0, sizeof(sums[0]));
		sums[nsums].cgid = e->cgid;
		h->val = ++nsums;
	}
	if (h->val && e->type < EV_MAX)
		sums[h->val - 1].cnt[e->type]++;
}

static void print_summary(uint64_t dropped, double secs)
{
	fprintf(stderr, "\n== summary: %llu events in %.1fs", (unsigned long long)total_events, secs);
	if (dropped)
		fprintf(stderr, ", %llu DROPPED (ring buffer full)", (unsigned long long)dropped);
	fprintf(stderr, " ==\n%-24s %8s %8s %8s %8s %8s %8s\n", "cgroup", "exec", "open",
		"unlink", "connect", "bind", "accept");
	for (size_t i = 0; i < nsums; i++) {
		char label[96];

		cg_label(sums[i].cgid, label, sizeof(label));
		fprintf(stderr, "%-24.24s %8llu %8llu %8llu %8llu %8llu %8llu\n", label,
			(unsigned long long)sums[i].cnt[EV_EXEC], (unsigned long long)sums[i].cnt[EV_OPEN],
			(unsigned long long)sums[i].cnt[EV_UNLINK], (unsigned long long)sums[i].cnt[EV_CONNECT],
			(unsigned long long)sums[i].cnt[EV_BIND], (unsigned long long)sums[i].cnt[EV_ACCEPT]);
	}
}

/* ------------------------------------------------------------------ alerts */

static void on_alert(void *ctx, const struct alert *a)
{
	char label[96], ts[48], esc_msg[700], esc_lbl[200], esc_comm[64];

	cg_label(a->cgid, label, sizeof(label));
	fmt_time(a->ts_ns, 1, ts, sizeof(ts));
	json_escape_buf(esc_msg, sizeof(esc_msg), a->msg);
	json_escape_buf(esc_lbl, sizeof(esc_lbl), label);
	json_escape_buf(esc_comm, sizeof(esc_comm), a->comm);

	if (opt.json || alerts_fp) {
		char line[1400];

		snprintf(line, sizeof(line),
			 "{\"ts\":\"%s\",\"type\":\"alert\",\"severity\":\"%s\",\"kind\":\"%s\","
			 "\"container\":\"%s\",\"cgroup_id\":%llu,\"pid\":%u,\"comm\":\"%s\","
			 "\"message\":\"%s\"}\n",
			 ts, a->severity, a->kind, esc_lbl, (unsigned long long)a->cgid, a->pid,
			 esc_comm, esc_msg);
		if (opt.json)
			fputs(line, stdout);
		if (alerts_fp) {
			fputs(line, alerts_fp);
			fflush(alerts_fp);
		}
	}
	if (!opt.json) {
		char t[48];

		fmt_time(a->ts_ns, 0, t, sizeof(t));
		printf("%s \033[1;31mALERT\033[0m [%s] %s (%s): %s\n", t, a->severity, a->kind, label, a->msg);
	}
}

/* ------------------------------------------------------------ ring buffer */

static int handle_event(void *ctx, void *data, size_t sz)
{
	const struct event *e = data;
	char label[96];

	if (sz < sizeof(*e))
		return 0;
	total_events++;
	cg_label(e->cgid, label, sizeof(label));
	if (!opt.quiet)
		print_event(label, e);
	summary_record(e);
	if (flame)
		flame_record(label, e);
	if (anom)
		anomaly_event(anom, e);
	return 0;
}

/* ------------------------------------------------------------------- main */

static int write_file(const char *path, void (*fn)(FILE *, void *), void *arg)
{
	FILE *f = fopen(path, "w");

	if (!f) {
		fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
		return -1;
	}
	fn(f, arg);
	fclose(f);
	return 0;
}

static void svg_writer(FILE *f, void *arg)
{
	char sub[160];
	double secs = *(double *)arg;

	snprintf(sub, sizeof(sub), "%llu syscall events over %.1fs - width = event count; stack = cgroup > comm > syscall > target",
		 (unsigned long long)total_events, secs);
	flame_write_svg(flame, f, "ebpf-syscall-tracer flamegraph", sub);
}

static void folded_writer(FILE *f, void *arg) { flame_write_folded(flame, f); }

int main(int argc, char **argv)
{
	struct tracer_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct bpf_link *links[32];
	int nlinks = 0, err = 0, cgfds[MAX_CGROUPS], ncgfds = 0;
	uint64_t start_ns, next_tick;
	struct timespec rt, mt;
	struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
	double elapsed;
	uint64_t dropped = 0;

	if (parse_args(argc, argv))
		return 2;
	if (geteuid() != 0)
		fprintf(stderr, "warning: not running as root, loading BPF will probably fail\n");

	if (cg_init() && (opt.ncg || opt.ncont)) {
		fprintf(stderr, "error: cgroup v2 is not mounted; --cgroup/--container need it\n");
		return 1;
	}

	clock_gettime(CLOCK_REALTIME, &rt);
	clock_gettime(CLOCK_MONOTONIC, &mt);
	boot_off_ns = ((uint64_t)rt.tv_sec * 1000000000ULL + rt.tv_nsec) -
		      ((uint64_t)mt.tv_sec * 1000000000ULL + mt.tv_nsec);

	/* resolve scope before loading: ncgroups is a read-only global */
	for (int i = 0; i < opt.ncg + opt.ncont; i++) {
		char abs[512];
		uint64_t id;
		int is_cont = i >= opt.ncg;
		const char *spec = is_cont ? opt.containers[i - opt.ncg] : opt.cgroups[i];
		int rc = is_cont ? cg_find_container(spec, abs, sizeof(abs), &id)
				 : cg_resolve_path(spec, abs, sizeof(abs), &id);

		if (rc) {
			fprintf(stderr, "error: cannot find %s '%s'\n", is_cont ? "container" : "cgroup", spec);
			err = 1;
			goto out;
		}
		cgfds[ncgfds] = open(abs, O_RDONLY | O_DIRECTORY);
		if (cgfds[ncgfds] < 0) {
			fprintf(stderr, "error: open %s: %s\n", abs, strerror(errno));
			err = 1;
			goto out;
		}
		ncgfds++;
		fprintf(stderr, "scope: %s -> %s\n", spec, abs);
	}

	setrlimit(RLIMIT_MEMLOCK, &rl);
	libbpf_set_print(libbpf_print);

	skel = tracer_bpf__open();
	if (!skel) {
		fprintf(stderr, "error: failed to open BPF skeleton\n");
		err = 1;
		goto out;
	}
	skel->rodata->self_tgid = getpid();
	skel->rodata->ncgroups = ncgfds;
	skel->rodata->type_mask = opt.type_mask;

	if (tracer_bpf__load(skel)) {
		fprintf(stderr, "error: failed to load BPF programs (need root and kernel >= 5.8)\n");
		err = 1;
		goto out;
	}
	for (int i = 0; i < ncgfds; i++) {
		__u32 k = i;

		if (bpf_map_update_elem(bpf_map__fd(skel->maps.cgroup_filter), &k, &cgfds[i], BPF_ANY)) {
			fprintf(stderr, "error: cannot add cgroup #%d to filter: %s\n", i, strerror(errno));
			err = 1;
			goto out;
		}
	}

	{
		struct bpf_program *prog;

		bpf_object__for_each_program(prog, skel->obj) {
			struct bpf_link *l = bpf_program__attach(prog);

			if (libbpf_get_error(l)) {
				fprintf(stderr, "note: cannot attach %s (syscall absent on this kernel/arch?)\n",
					bpf_program__name(prog));
				continue;
			}
			if (nlinks < 32)
				links[nlinks++] = l;
		}
	}
	if (!nlinks) {
		fprintf(stderr, "error: no tracepoint could be attached (is tracefs mounted? "
				"try: mount -t tracefs nodev /sys/kernel/tracing)\n");
		err = 1;
		goto out;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "error: cannot create ring buffer\n");
		err = 1;
		goto out;
	}

	if (opt.svg_path || opt.folded_path) {
		flame = flame_new();
		if (!flame) { err = 1; goto out; }
	}
	if (ht_init(&sum_idx, 1 << 12)) { err = 1; goto out; }
	if (opt.anomaly) {
		anom = anomaly_new(&opt.acfg, on_alert, NULL);
		if (!anom) { err = 1; goto out; }
	}
	if (opt.alerts_path) {
		alerts_fp = fopen(opt.alerts_path, "a");
		if (!alerts_fp)
			fprintf(stderr, "warning: cannot open %s: %s\n", opt.alerts_path, strerror(errno));
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	setvbuf(stdout, NULL, _IOLBF, 0);

	fprintf(stderr, "tracing %d probes%s... Ctrl-C to stop\n", nlinks,
		ncgfds ? "" : " on all cgroups");
	if (!opt.json && !opt.quiet)
		printf("%-15s %-22s %-15s %6s %5s %-8s %s\n", "TIME", "CGROUP", "COMM", "PID", "UID",
		       "SYSCALL", "DETAIL");

	start_ns = mono_ns();
	next_tick = start_ns + 1000000000ULL;
	while (!stop_flag) {
		uint64_t now;

		err = ring_buffer__poll(rb, 100);
		if (err < 0 && err != -EINTR) {
			fprintf(stderr, "error polling ring buffer: %d\n", err);
			break;
		}
		err = 0;
		now = mono_ns();
		if (anom && now >= next_tick) {
			anomaly_tick(anom, now);
			next_tick += 1000000000ULL;
			if (now > next_tick)
				next_tick = now + 1000000000ULL;
		}
		if (opt.duration && now - start_ns >= (uint64_t)opt.duration * 1000000000ULL)
			break;
	}
	ring_buffer__consume(rb);
	elapsed = (mono_ns() - start_ns) / 1e9;

	{
		__u32 k = 0;

		bpf_map_lookup_elem(bpf_map__fd(skel->maps.stats), &k, &dropped);
	}
	print_summary(dropped, elapsed);
	if (anom)
		fprintf(stderr, "%llu alert(s) raised\n", (unsigned long long)anomaly_alert_count(anom));
	if (flame && opt.svg_path && !write_file(opt.svg_path, svg_writer, &elapsed))
		fprintf(stderr, "flamegraph written to %s\n", opt.svg_path);
	if (flame && opt.folded_path && !write_file(opt.folded_path, folded_writer, NULL))
		fprintf(stderr, "folded stacks written to %s\n", opt.folded_path);

out:
	ring_buffer__free(rb);
	for (int i = 0; i < nlinks; i++)
		bpf_link__destroy(links[i]);
	tracer_bpf__destroy(skel);
	for (int i = 0; i < ncgfds; i++)
		close(cgfds[i]);
	if (alerts_fp)
		fclose(alerts_fp);
	anomaly_free(anom);
	flame_free(flame);
	ht_free(&sum_idx);
	free(sums);
	return err ? 1 : 0;
}
