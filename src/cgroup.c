// SPDX-License-Identifier: MIT
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "cgroup.h"
#include "util.h"

#define MAX_DEPTH 24

struct cg_entry {
	char path[256]; /* relative to root, starts with '/' */
	char label[96];
};

static char root[256];
static struct cg_entry *entries;
static size_t nentries, capentries;
static struct ht index_ht;
static int index_ready;
static uint64_t last_scan_ns;

int cg_init(void)
{
	FILE *f = fopen("/proc/self/mounts", "r");
	char dev[128], mp[256], type[64];
	char line[1024];

	root[0] = 0;
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%127s %255s %63s", dev, mp, type) == 3 &&
		    !strcmp(type, "cgroup2")) {
			snprintf(root, sizeof(root), "%s", mp);
			break;
		}
	}
	fclose(f);
	return root[0] ? 0 : -1;
}

const char *cg_root(void) { return root; }

static int is_hex(const char *s, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (!isxdigit((unsigned char)s[i]))
			return 0;
	return 1;
}

void cg_make_label(const char *rel, char *out, size_t n)
{
	size_t len = strlen(rel);

	/* container id: a run of >= 64 hex chars inside the path */
	for (size_t i = 0; i + 64 <= len; i++) {
		if (!is_hex(rel + i, 64))
			continue;
		if (i > 0 && isxdigit((unsigned char)rel[i - 1]))
			continue;
		const char *rt = "ctr";
		if (strstr(rel, "libpod"))          rt = "podman";
		else if (strstr(rel, "crio"))       rt = "crio";
		else if (strstr(rel, "containerd")) rt = "containerd";
		else if (strstr(rel, "docker"))     rt = "docker";
		snprintf(out, n, "%s:%.12s", rt, rel + i);
		return;
	}
	if (!len || !strcmp(rel, "/")) {
		snprintf(out, n, "root");
		return;
	}
	/* otherwise: last two path components */
	const char *end = rel + len;
	const char *p = end;
	int seen = 0;

	while (p > rel) {
		p--;
		if (*p == '/' && p + 1 != end) {
			if (++seen == 2) {
				p++;
				break;
			}
		}
	}
	if (*p == '/')
		p++;
	snprintf(out, n, "%s", p);
}

static void add_entry(uint64_t id, const char *rel)
{
	int created = 0;
	struct ht_ent *e;

	if (!index_ready) {
		if (ht_init(&index_ht, 1 << 16))
			return;
		index_ready = 1;
	}
	e = ht_insert(&index_ht, id, &created);
	if (!e || !created)
		return;
	if (nentries == capentries) {
		size_t nc = capentries ? capentries * 2 : 256;
		struct cg_entry *ne = realloc(entries, nc * sizeof(*ne));

		if (!ne) {
			return;
		}
		entries = ne;
		capentries = nc;
	}
	snprintf(entries[nentries].path, sizeof(entries[nentries].path), "%s", rel);
	cg_make_label(rel, entries[nentries].label, sizeof(entries[nentries].label));
	e->val = nentries + 1;
	nentries++;
}

typedef int (*walk_cb)(const char *abs, const char *rel, uint64_t ino, void *ctx);

static int walk(const char *abs, const char *rel, int depth, walk_cb cb, void *ctx)
{
	DIR *d;
	struct dirent *de;
	struct stat st;

	if (depth > MAX_DEPTH)
		return 0;
	if (stat(abs, &st) == 0 && cb(abs, rel, (uint64_t)st.st_ino, ctx))
		return 1;
	d = opendir(abs);
	if (!d)
		return 0;
	while ((de = readdir(d))) {
		char cabs[1024], crel[1024];
		struct stat cst;

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (de->d_type != DT_DIR && de->d_type != DT_UNKNOWN)
			continue;
		snprintf(cabs, sizeof(cabs), "%s/%s", abs, de->d_name);
		snprintf(crel, sizeof(crel), "%s/%s", rel, de->d_name);
		if (de->d_type == DT_UNKNOWN &&
		    (lstat(cabs, &cst) || !S_ISDIR(cst.st_mode)))
			continue;
		if (walk(cabs, crel, depth + 1, cb, ctx)) {
			closedir(d);
			return 1;
		}
	}
	closedir(d);
	return 0;
}

static int scan_cb(const char *abs, const char *rel, uint64_t ino, void *ctx)
{
	add_entry(ino, rel);
	return 0;
}

static void rescan(void)
{
	uint64_t now = mono_ns();

	if (!root[0] || (last_scan_ns && now - last_scan_ns < 1000000000ULL))
		return;
	last_scan_ns = now;
	walk(root, "", 0, scan_cb, NULL);
}

static struct cg_entry *lookup(uint64_t id)
{
	struct ht_ent *e;

	if (!index_ready || !(e = ht_find(&index_ht, id))) {
		rescan();
		if (!index_ready || !(e = ht_find(&index_ht, id)))
			return NULL;
	}
	return &entries[e->val - 1];
}

void cg_label(uint64_t id, char *out, size_t n)
{
	struct cg_entry *e = lookup(id);

	if (e)
		snprintf(out, n, "%s", e->label);
	else
		snprintf(out, n, "cgid:%llu", (unsigned long long)id);
}

void cg_path(uint64_t id, char *out, size_t n)
{
	struct cg_entry *e = lookup(id);

	snprintf(out, n, "%s", e ? e->path : "");
}

int cg_resolve_path(const char *spec, char *abs_out, size_t n, uint64_t *id)
{
	struct stat st;
	char tmp[1024];

	if (spec[0] == '/' && !stat(spec, &st) && S_ISDIR(st.st_mode)) {
		snprintf(tmp, sizeof(tmp), "%s", spec);
	} else if (root[0]) {
		snprintf(tmp, sizeof(tmp), "%s/%s", root, spec[0] == '/' ? spec + 1 : spec);
	} else {
		return -1;
	}
	if (stat(tmp, &st) || !S_ISDIR(st.st_mode))
		return -1;
	snprintf(abs_out, n, "%s", tmp);
	*id = (uint64_t)st.st_ino;
	return 0;
}

struct find_ctx {
	const char *needle;
	char abs[512];
	uint64_t ino;
	int found;
};

static int find_cb(const char *abs, const char *rel, uint64_t ino, void *c)
{
	struct find_ctx *f = c;
	const char *base = strrchr(rel, '/');

	base = base ? base + 1 : rel;
	if (*base && strstr(base, f->needle)) {
		snprintf(f->abs, sizeof(f->abs), "%s", abs);
		f->ino = ino;
		f->found = 1;
		return 1;
	}
	return 0;
}

static int name_ok(const char *s)
{
	if (!*s)
		return 0;
	for (; *s; s++)
		if (!isalnum((unsigned char)*s) && *s != '_' && *s != '.' && *s != '-')
			return 0;
	return 1;
}

static int inspect_id(const char *tool, const char *name, char *id, size_t n)
{
	char cmd[512];
	FILE *p;

	snprintf(cmd, sizeof(cmd), "%s inspect --format '{{.Id}}' %s 2>/dev/null", tool, name);
	p = popen(cmd, "r");
	if (!p)
		return -1;
	if (!fgets(id, n, p)) {
		pclose(p);
		return -1;
	}
	pclose(p);
	id[strcspn(id, "\r\n")] = 0;
	return is_hex(id, strlen(id)) && strlen(id) >= 12 ? 0 : -1;
}

int cg_find_container(const char *spec, char *abs_out, size_t n, uint64_t *id)
{
	struct find_ctx f = { 0 };
	char hex[160];
	size_t len = strlen(spec);

	if (!root[0] || !name_ok(spec))
		return -1;
	f.needle = spec;
	if (!(len >= 4 && is_hex(spec, len) && (walk(root, "", 0, find_cb, &f), f.found))) {
		/* not a (known) hex id: try as a container name */
		f.found = 0;
		if (inspect_id("docker", spec, hex, sizeof(hex)) &&
		    inspect_id("podman", spec, hex, sizeof(hex)))
			return -1;
		f.needle = hex;
		walk(root, "", 0, find_cb, &f);
	}
	if (!f.found)
		return -1;
	snprintf(abs_out, n, "%s", f.abs);
	*id = f.ino;
	return 0;
}
