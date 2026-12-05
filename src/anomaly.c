// SPDX-License-Identifier: MIT
/*
 * Userspace anomaly detection. Three families of checks:
 *
 *  1. Behavioural baselines (per cgroup): after a learning window, the first
 *     execution of a binary, first outbound destination or first listening
 *     port in that cgroup raises an alert.
 *  2. Rate spikes (per cgroup x syscall class): EWMA mean/variance of events
 *     per second; alert when the current second exceeds mean + sigma*std.
 *  3. Static rules: credential files, container sockets, /proc/PID/mem,
 *     exec from /tmp or memfd, and so on.
 */
#include <arpa/inet.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "anomaly.h"
#include "util.h"

#define AT_EMPTY_PATH_FLAG 0x1000
#define O_ACCMODE_  3
#define O_CREAT_    0100
#define O_TRUNC_    01000
#define O_APPEND_   02000
#define EWMA_ALPHA  0.2

struct rate_ent {
	uint64_t cgid;
	uint32_t type;
	uint64_t count;
	uint64_t ticks;
	double   mean, var;
};

struct anomaly {
	struct anomaly_cfg cfg;
	alert_fn fn;
	void *ctx;
	struct ht cg_first;   /* cgid -> first seen ts */
	struct ht seen;       /* behavioural baseline keys */
	struct ht cooldown;   /* alert key -> last alert ts */
	struct ht rate_idx;   /* (cgid,type) -> index+1 into rates */
	struct rate_ent *rates;
	size_t nrates, caprates;
	uint64_t nalerts;
};

struct rule {
	const char *kind;
	const char *sev;
	const char *eq, *prefix, *suffix, *contains;
	int write_only;
};

static const struct rule rules[] = {
	{ "credential_file_access",   "high",   "/etc/shadow",  NULL, NULL, NULL, 0 },
	{ "credential_file_access",   "high",   "/etc/gshadow", NULL, NULL, NULL, 0 },
	{ "sudoers_access",           "medium", NULL, "/etc/sudoers", NULL, NULL, 0 },
	{ "ssh_key_access",           "high",   NULL, NULL, NULL, "/.ssh/id_", 0 },
	{ "ssh_authorized_keys_write","high",   NULL, NULL, "/.ssh/authorized_keys", NULL, 1 },
	{ "cloud_credentials_access", "high",   NULL, NULL, NULL, ".aws/credentials", 0 },
	{ "k8s_serviceaccount_token", "medium", NULL, NULL, NULL, "serviceaccount/token", 0 },
	{ "container_socket_access",  "high",   NULL, NULL, "docker.sock", NULL, 0 },
	{ "container_socket_access",  "high",   NULL, NULL, "containerd.sock", NULL, 0 },
	{ "process_memory_access",    "high",   NULL, "/proc/", "/mem", NULL, 0 },
	{ "kernel_memory_access",     "high",   "/proc/kcore",  NULL, NULL, NULL, 0 },
	{ "kernel_memory_access",     "high",   "/dev/mem",     NULL, NULL, NULL, 0 },
	{ "kernel_memory_access",     "high",   "/dev/kmem",    NULL, NULL, NULL, 0 },
	{ "ld_preload_tamper",        "high",   "/etc/ld.so.preload", NULL, NULL, NULL, 1 },
	{ "cron_write",               "medium", NULL, "/etc/cron", NULL, NULL, 1 },
	{ "systemd_unit_write",       "medium", NULL, "/etc/systemd/system/", NULL, NULL, 1 },
};

static const unsigned short bad_ports[] = { 1337, 4444, 6667, 31337 };

static int rule_match(const struct rule *r, const char *p)
{
	size_t pl = strlen(p);

	if (r->eq)
		return !strcmp(p, r->eq);
	if (r->prefix && strncmp(p, r->prefix, strlen(r->prefix)))
		return 0;
	if (r->suffix) {
		size_t sl = strlen(r->suffix);

		if (pl < sl || strcmp(p + pl - sl, r->suffix))
			return 0;
	}
	if (r->contains && !strstr(p, r->contains))
		return 0;
	return r->prefix || r->suffix || r->contains;
}

struct anomaly *anomaly_new(const struct anomaly_cfg *cfg, alert_fn fn, void *ctx)
{
	struct anomaly *a = calloc(1, sizeof(*a));

	if (!a)
		return NULL;
	a->cfg = *cfg;
	a->fn = fn;
	a->ctx = ctx;
	if (ht_init(&a->cg_first, 1 << 12) || ht_init(&a->seen, 1 << 20) ||
	    ht_init(&a->cooldown, 1 << 16) || ht_init(&a->rate_idx, 1 << 13)) {
		anomaly_free(a);
		return NULL;
	}
	return a;
}

void anomaly_free(struct anomaly *a)
{
	if (!a)
		return;
	ht_free(&a->cg_first);
	ht_free(&a->seen);
	ht_free(&a->cooldown);
	ht_free(&a->rate_idx);
	free(a->rates);
	free(a);
}

uint64_t anomaly_alert_count(const struct anomaly *a) { return a->nalerts; }

static void emit(struct anomaly *a, const char *sev, const char *kind, uint64_t ts,
		 uint64_t cgid, uint32_t pid, const char *comm, const char *ckey,
		 const char *fmt, ...)
{
	struct alert al;
	va_list ap;
	uint64_t key = hash64(cgid, kind, strlen(kind));
	int created = 0;
	struct ht_ent *c;

	key = hash64(key, ckey, strlen(ckey));
	c = ht_insert(&a->cooldown, key, &created);
	if (c) {
		if (!created && ts - c->val < (uint64_t)a->cfg.cooldown_sec * 1000000000ULL)
			return;
		c->val = ts;
	}
	memset(&al, 0, sizeof(al));
	al.severity = sev;
	al.kind = kind;
	al.ts_ns = ts;
	al.cgid = cgid;
	al.pid = pid;
	snprintf(al.comm, sizeof(al.comm), "%s", comm ? comm : "-");
	va_start(ap, fmt);
	vsnprintf(al.msg, sizeof(al.msg), fmt, ap);
	va_end(ap);
	a->nalerts++;
	a->fn(a->ctx, &al);
}

static const char *fmt_addr(const struct event *e, char *buf, size_t n)
{
	if (e->family == AF_INET)
		inet_ntop(AF_INET, e->addr, buf, n);
	else if (e->family == AF_INET6)
		inet_ntop(AF_INET6, e->addr, buf, n);
	else
		snprintf(buf, n, "?");
	return buf;
}

static int is_local_addr(const struct event *e)
{
	static const uint8_t zero[16];
	static const uint8_t lo6[16] = { [15] = 1 };

	if (e->family == AF_INET)
		return e->addr[0] == 127 || !memcmp(e->addr, zero, 4);
	if (e->family == AF_INET6)
		return !memcmp(e->addr, zero, 16) || !memcmp(e->addr, lo6, 16);
	return 1;
}

static struct rate_ent *rate_get(struct anomaly *a, uint64_t cgid, uint32_t type)
{
	uint64_t key = hash64(cgid, &type, sizeof(type));
	int created = 0;
	struct ht_ent *h = ht_insert(&a->rate_idx, key, &created);

	if (!h)
		return NULL;
	if (created) {
		if (a->nrates == a->caprates) {
			size_t nc = a->caprates ? a->caprates * 2 : 64;
			struct rate_ent *nr = realloc(a->rates, nc * sizeof(*nr));

			if (!nr) {
				h->val = 0;
				return NULL;
			}
			a->rates = nr;
			a->caprates = nc;
		}
		memset(&a->rates[a->nrates], 0, sizeof(a->rates[0]));
		a->rates[a->nrates].cgid = cgid;
		a->rates[a->nrates].type = type;
		h->val = ++a->nrates;
	}
	return h->val ? &a->rates[h->val - 1] : NULL;
}

static int is_write_open(uint32_t flags)
{
	return (flags & O_ACCMODE_) != 0 || (flags & (O_CREAT_ | O_TRUNC_ | O_APPEND_));
}

static void check_rules(struct anomaly *a, const struct event *e, int is_write)
{
	for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
		const struct rule *r = &rules[i];

		if (r->write_only && !is_write)
			continue;
		if (rule_match(r, e->path)) {
			emit(a, r->sev, r->kind, e->ts_ns, e->cgid, e->pid, e->comm,
			     e->path, "%s[%u] touched %s", e->comm, e->pid, e->path);
			return;
		}
	}
}

static int seen_first(struct anomaly *a, uint64_t key)
{
	int created = 0;

	return ht_insert(&a->seen, key, &created) && created;
}

void anomaly_event(struct anomaly *a, const struct event *e)
{
	struct ht_ent *f;
	int created = 0;
	int learning;
	struct rate_ent *r;
	char ab[64];

	f = ht_insert(&a->cg_first, e->cgid, &created);
	if (f && created)
		f->val = e->ts_ns;
	learning = f && (e->ts_ns - f->val) < (uint64_t)(a->cfg.learn_sec * 1e9);

	if ((r = rate_get(a, e->cgid, e->type)))
		r->count++;

	switch (e->type) {
	case EV_EXEC: {
		static const char *tmp[] = { "/tmp/", "/var/tmp/", "/dev/shm/" };
		int fileless = (!e->path[0] && (e->flags & AT_EMPTY_PATH_FLAG)) ||
			       !strncmp(e->path, "/proc/self/fd/", 14) ||
			       (!strncmp(e->path, "/proc/", 6) && strstr(e->path, "/fd/"));

		if (fileless)
			emit(a, "high", "fileless_exec", e->ts_ns, e->cgid, e->pid, e->comm,
			     e->comm, "%s[%u] executed from a file descriptor (memfd/fexecve)",
			     e->comm, e->pid);
		for (size_t i = 0; i < sizeof(tmp) / sizeof(tmp[0]); i++)
			if (!strncmp(e->path, tmp[i], strlen(tmp[i])))
				emit(a, "high", "exec_from_tmp", e->ts_ns, e->cgid, e->pid,
				     e->comm, e->path, "%s[%u] executed %s from a writable dir",
				     e->comm, e->pid, e->path);
		if (e->path[0]) {
			uint64_t k = hash64(hash64(e->cgid, "E", 1), e->path, strlen(e->path));

			if (seen_first(a, k) && !learning)
				emit(a, "low", "new_exec", e->ts_ns, e->cgid, e->pid, e->comm,
				     e->path, "first execution of %s in this cgroup (parent %s[%u])",
				     e->path, e->comm, e->pid);
		}
		break;
	}
	case EV_OPEN:
		check_rules(a, e, is_write_open(e->flags));
		break;
	case EV_UNLINK:
		check_rules(a, e, 1);
		break;
	case EV_CONNECT:
		if (e->family == AF_UNIX) {
			check_rules(a, e, 0);
			break;
		}
		if (e->family != AF_INET && e->family != AF_INET6)
			break;
		fmt_addr(e, ab, sizeof(ab));
		for (size_t i = 0; i < sizeof(bad_ports) / sizeof(bad_ports[0]); i++)
			if (e->port == bad_ports[i] && !is_local_addr(e)) {
				char ck[96];

				snprintf(ck, sizeof(ck), "%s:%u", ab, e->port);
				emit(a, "medium", "suspicious_port", e->ts_ns, e->cgid, e->pid,
				     e->comm, ck, "%s[%u] connected to %s:%u (commonly abused port)",
				     e->comm, e->pid, ab, e->port);
			}
		if (!is_local_addr(e)) {
			uint64_t k = hash64(e->cgid, "C", 1);

			k = hash64(k, e->addr, 16);
			k = hash64(k, &e->port, sizeof(e->port));
			if (seen_first(a, k) && !learning) {
				char ck[96];

				snprintf(ck, sizeof(ck), "%s:%u", ab, e->port);
				emit(a, "medium", "new_connect", e->ts_ns, e->cgid, e->pid, e->comm,
				     ck, "%s[%u] first connection to %s:%u in this cgroup",
				     e->comm, e->pid, ab, e->port);
			}
		}
		break;
	case EV_BIND:
		if ((e->family == AF_INET || e->family == AF_INET6) && e->port) {
			uint64_t k = hash64(e->cgid, "B", 1);

			k = hash64(k, &e->port, sizeof(e->port));
			if (seen_first(a, k) && !learning) {
				char ck[16];

				snprintf(ck, sizeof(ck), "%u", e->port);
				emit(a, "medium", "new_listener", e->ts_ns, e->cgid, e->pid, e->comm,
				     ck, "%s[%u] started listening on port %u (new in this cgroup)",
				     e->comm, e->pid, e->port);
			}
		}
		break;
	default:
		break;
	}
}

static const char *type_name(uint32_t t)
{
	static const char *n[] = { "?", "exec", "open", "unlink", "connect", "bind", "accept" };

	return t < EV_MAX ? n[t] : "?";
}

void anomaly_tick(struct anomaly *a, uint64_t now_ns)
{
	uint64_t learn_ticks = (uint64_t)ceil(a->cfg.learn_sec);

	for (size_t i = 0; i < a->nrates; i++) {
		struct rate_ent *r = &a->rates[i];
		double x = (double)r->count;
		int anomalous = 0;

		r->count = 0;
		r->ticks++;
		if (r->ticks == 1) {
			r->mean = x;
			continue;
		}
		if (r->ticks > learn_ticks) {
			double sd = sqrt(r->var);
			double floor_sd = 0.25 * r->mean > 1.0 ? 0.25 * r->mean : 1.0;
			double thr;

			if (sd < floor_sd)
				sd = floor_sd;
			thr = r->mean + a->cfg.sigma * sd;
			if (x >= a->cfg.min_rate && x > thr) {
				char ck[16];

				anomalous = 1;
				snprintf(ck, sizeof(ck), "%u", r->type);
				emit(a, "medium", "rate_spike", now_ns, r->cgid, 0, "-", ck,
				     "%s syscall rate %.0f/s vs baseline %.1f/s (threshold %.1f/s)",
				     type_name(r->type), x, r->mean, thr);
			}
		}
		if (!anomalous) {
			double d = x - r->mean;

			r->mean += EWMA_ALPHA * d;
			r->var = (1.0 - EWMA_ALPHA) * (r->var + EWMA_ALPHA * d * d);
		}
	}
}
