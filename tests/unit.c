// SPDX-License-Identifier: MIT
/* Unit tests for the pure-userspace parts: flamegraph, anomaly engine, labels. */
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "../src/anomaly.h"
#include "../src/cgroup.h"
#include "../src/flame.h"
#include "../src/util.h"

#define S 1000000000ULL

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

struct captured { int n; char kind[16][40]; };

static void cap(void *ctx, const struct alert *a)
{
	struct captured *c = ctx;

	if (c->n < 16)
		snprintf(c->kind[c->n], 40, "%s", a->kind);
	c->n++;
}

static int has(struct captured *c, const char *k)
{
	for (int i = 0; i < c->n && i < 16; i++)
		if (!strcmp(c->kind[i], k))
			return 1;
	return 0;
}

static struct event ev(uint64_t ts, uint32_t type, const char *path)
{
	struct event e;

	memset(&e, 0, sizeof(e));
	e.ts_ns = ts; e.cgid = 42; e.pid = 7; e.type = type;
	snprintf(e.comm, sizeof(e.comm), "proc");
	snprintf(e.path, sizeof(e.path), "%s", path);
	return e;
}

static void test_flame(void)
{
	struct flame *f = flame_new();
	const char *a[] = { "c1", "nginx", "open", "etc", "passwd" };
	const char *b[] = { "c1", "nginx", "connect", "10.0.0.1", ":443" };
	char *buf = NULL; size_t sz = 0;
	FILE *m;

	flame_add(f, a, 5); flame_add(f, a, 5); flame_add(f, b, 5);
	CHECK(flame_total(f) == 3);

	m = open_memstream(&buf, &sz); flame_write_folded(f, m); fclose(m);
	CHECK(strstr(buf, "c1;nginx;open;etc;passwd 2\n"));
	CHECK(strstr(buf, "c1;nginx;connect;10.0.0.1;:443 1\n"));
	free(buf);

	m = open_memstream(&buf, &sz); flame_write_svg(f, m, "t<&>", "sub"); fclose(m);
	CHECK(strstr(buf, "<svg") && strstr(buf, "</svg>"));
	CHECK(strstr(buf, "t&lt;&amp;&gt;"));
	free(buf);

	const char *evil[] = { "x;y", "a\nb" };
	flame_add(f, evil, 2);
	m = open_memstream(&buf, &sz); flame_write_folded(f, m); fclose(m);
	CHECK(strstr(buf, "x:y;a b 1\n"));
	free(buf);
	flame_free(f);
}

static void test_label(void)
{
	char o[96];
	char id[65];

	memset(id, 'a', 64); id[64] = 0;
	char p[256];
	snprintf(p, sizeof(p), "/system.slice/docker-%s.scope", id);
	cg_make_label(p, o, sizeof(o));
	CHECK(!strcmp(o, "docker:aaaaaaaaaaaa"));
	snprintf(p, sizeof(p), "/kubepods.slice/x/cri-containerd-%s.scope", id);
	cg_make_label(p, o, sizeof(o));
	CHECK(!strcmp(o, "containerd:aaaaaaaaaaaa"));
	cg_make_label("/system.slice/ssh.service", o, sizeof(o));
	CHECK(!strcmp(o, "system.slice/ssh.service"));
	cg_make_label("", o, sizeof(o));
	CHECK(!strcmp(o, "root"));
}

static void test_anomaly(void)
{
	struct anomaly_cfg cfg = { .learn_sec = 5, .sigma = 4, .min_rate = 50, .cooldown_sec = 60 };
	struct captured c = { 0 };
	struct anomaly *a = anomaly_new(&cfg, cap, &c);
	struct event e;

	/* learning window: no new_exec alert */
	e = ev(1 * S, EV_EXEC, "/bin/ls"); anomaly_event(a, &e);
	CHECK(c.n == 0);
	/* after learning: known binary quiet, new binary alerts */
	e = ev(10 * S, EV_EXEC, "/bin/ls"); anomaly_event(a, &e);
	CHECK(c.n == 0);
	e = ev(10 * S, EV_EXEC, "/bin/nc"); anomaly_event(a, &e);
	CHECK(has(&c, "new_exec"));
	/* tmp exec + fileless */
	e = ev(11 * S, EV_EXEC, "/tmp/x"); anomaly_event(a, &e);
	CHECK(has(&c, "exec_from_tmp"));
	e = ev(11 * S, EV_EXEC, ""); e.flags = 0x1000; anomaly_event(a, &e);
	CHECK(has(&c, "fileless_exec"));
	/* sensitive files: read of authorized_keys is fine, write is not */
	int before = c.n;
	e = ev(12 * S, EV_OPEN, "/home/u/.ssh/authorized_keys"); e.flags = 0; anomaly_event(a, &e);
	CHECK(c.n == before);
	e = ev(12 * S, EV_OPEN, "/home/u/.ssh/authorized_keys"); e.flags = 01; anomaly_event(a, &e);
	CHECK(has(&c, "ssh_authorized_keys_write"));
	e = ev(12 * S, EV_OPEN, "/etc/shadow"); anomaly_event(a, &e);
	CHECK(has(&c, "credential_file_access"));
	e = ev(12 * S, EV_OPEN, "/proc/1234/mem"); anomaly_event(a, &e);
	CHECK(has(&c, "process_memory_access"));
	before = c.n;
	e = ev(12 * S, EV_OPEN, "/proc/meminfo"); anomaly_event(a, &e);
	CHECK(c.n == before);
	/* cooldown: identical alert suppressed */
	before = c.n;
	e = ev(13 * S, EV_OPEN, "/etc/shadow"); anomaly_event(a, &e);
	CHECK(c.n == before);
	/* network: new destination after learning, loopback ignored */
	e = ev(14 * S, EV_CONNECT, ""); e.family = AF_INET; e.port = 443;
	inet_pton(AF_INET, "198.51.100.7", e.addr); anomaly_event(a, &e);
	CHECK(has(&c, "new_connect"));
	before = c.n;
	e = ev(14 * S, EV_CONNECT, ""); e.family = AF_INET; e.port = 80;
	inet_pton(AF_INET, "127.0.0.1", e.addr); anomaly_event(a, &e);
	CHECK(c.n == before);
	e = ev(15 * S, EV_CONNECT, ""); e.family = AF_INET; e.port = 4444;
	inet_pton(AF_INET, "198.51.100.8", e.addr); anomaly_event(a, &e);
	CHECK(has(&c, "suspicious_port"));
	e = ev(15 * S, EV_BIND, ""); e.family = AF_INET; e.port = 8080; anomaly_event(a, &e);
	CHECK(has(&c, "new_listener"));
	e = ev(16 * S, EV_CONNECT, "/var/run/docker.sock"); e.family = AF_UNIX; anomaly_event(a, &e);
	CHECK(has(&c, "container_socket_access"));
	anomaly_free(a);

	/* rate spike: steady ~10/s baseline, then 1000/s */
	struct captured c2 = { 0 };
	cfg.learn_sec = 10;
	a = anomaly_new(&cfg, cap, &c2);
	uint64_t t = 100 * S;
	for (int sec = 0; sec < 30; sec++) {
		for (int i = 0; i < 10; i++) { e = ev(t, EV_OPEN, "/etc/hosts"); anomaly_event(a, &e); }
		t += S; anomaly_tick(a, t);
	}
	CHECK(!has(&c2, "rate_spike"));
	for (int i = 0; i < 1000; i++) { e = ev(t, EV_OPEN, "/etc/hosts"); anomaly_event(a, &e); }
	t += S; anomaly_tick(a, t);
	CHECK(has(&c2, "rate_spike"));
	anomaly_free(a);
}

static void test_ht(void)
{
	struct ht h; int created;

	CHECK(!ht_init(&h, 16));
	CHECK(ht_insert(&h, 5, &created) && created);
	CHECK(ht_insert(&h, 5, &created) && !created);
	CHECK(ht_find(&h, 5) && !ht_find(&h, 6));
	CHECK(ht_insert(&h, 0, &created) && ht_find(&h, 0));
	for (uint64_t k = 100; k < 120; k++) ht_insert(&h, k, NULL);
	CHECK(h.n <= 12); /* 75% load cap */
	ht_free(&h);
}

int main(void)
{
	test_ht(); test_label(); test_flame(); test_anomaly();
	if (fails) { fprintf(stderr, "%d check(s) failed\n", fails); return 1; }
	printf("all unit tests passed\n");
	return 0;
}
