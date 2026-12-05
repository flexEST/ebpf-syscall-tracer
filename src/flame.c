// SPDX-License-Identifier: MIT
#include <stdlib.h>
#include <string.h>
#include "flame.h"
#include "util.h"

#define MAX_NODES     400000
#define MAX_CHILDREN  2000
#define FRAME_H       17
#define TOP_PAD       56
#define BOT_PAD       24
#define IMG_W         1400
#define X_PAD         10

struct fnode {
	char *name;
	uint64_t total;
	uint32_t nchild;
	struct fnode *child, *next;
};

struct flame {
	struct fnode root;
	size_t nodes;
};

struct flame *flame_new(void)
{
	struct flame *f = calloc(1, sizeof(*f));

	if (f)
		f->root.name = strdup("all");
	return f;
}

static void free_node(struct fnode *n)
{
	struct fnode *c = n->child, *nx;

	while (c) {
		nx = c->next;
		free_node(c);
		free(c);
		c = nx;
	}
	free(n->name);
}

void flame_free(struct flame *f)
{
	if (!f)
		return;
	free_node(&f->root);
	free(f);
}

uint64_t flame_total(const struct flame *f) { return f->root.total; }

static struct fnode *child_get(struct flame *f, struct fnode *p, const char *name)
{
	struct fnode *c;

	for (c = p->child; c; c = c->next)
		if (!strcmp(c->name, name))
			return c;
	if (f->nodes >= MAX_NODES || p->nchild >= MAX_CHILDREN) {
		if (strcmp(name, "(other)"))
			return child_get(f, p, "(other)");
	}
	c = calloc(1, sizeof(*c));
	if (!c)
		return NULL;
	c->name = strdup(name);
	if (!c->name) {
		free(c);
		return NULL;
	}
	c->next = p->child;
	p->child = c;
	p->nchild++;
	f->nodes++;
	return c;
}

void flame_add(struct flame *f, const char *const *frames, int n)
{
	struct fnode *node = &f->root;

	node->total++;
	for (int i = 0; i < n; i++) {
		char buf[160];
		size_t o = 0;

		for (const char *s = frames[i]; *s && o + 1 < sizeof(buf); s++, o++)
			buf[o] = (*s == ';') ? ':' : (*s == '\n' || *s == '\r') ? ' ' : *s;
		buf[o] = 0;
		if (!o)
			strcpy(buf, "(none)");
		node = child_get(f, node, buf);
		if (!node)
			return;
		node->total++;
	}
}

static int cmp_desc(const void *a, const void *b)
{
	const struct fnode *x = *(struct fnode *const *)a, *y = *(struct fnode *const *)b;

	if (x->total != y->total)
		return x->total < y->total ? 1 : -1;
	return strcmp(x->name, y->name);
}

static struct fnode **sorted_children(const struct fnode *n, size_t *cnt)
{
	struct fnode **arr = malloc((n->nchild + 1) * sizeof(*arr));
	size_t k = 0;

	if (!arr)
		return NULL;
	for (struct fnode *c = n->child; c; c = c->next)
		arr[k++] = c;
	qsort(arr, k, sizeof(*arr), cmp_desc);
	*cnt = k;
	return arr;
}

static void folded_rec(const struct fnode *n, char *path, size_t len, size_t cap, FILE *o)
{
	uint64_t kids = 0;
	size_t k;
	struct fnode **arr = sorted_children(n, &k);

	for (size_t i = 0; arr && i < k; i++)
		kids += arr[i]->total;
	if (n->total > kids && len)
		fprintf(o, "%s %llu\n", path, (unsigned long long)(n->total - kids));
	for (size_t i = 0; arr && i < k; i++) {
		size_t nl = strlen(arr[i]->name);

		if (len + nl + 2 >= cap)
			continue;
		if (len)
			path[len] = ';';
		memcpy(path + len + (len ? 1 : 0), arr[i]->name, nl + 1);
		folded_rec(arr[i], path, len + nl + (len ? 1 : 0), cap, o);
		path[len] = 0;
	}
	free(arr);
}

void flame_write_folded(const struct flame *f, FILE *o)
{
	char path[8192] = "";
	size_t k;
	struct fnode **arr = sorted_children(&f->root, &k);

	/* top-level frames are the first path element (no leading "all") */
	for (size_t i = 0; arr && i < k; i++) {
		size_t nl = strlen(arr[i]->name);

		memcpy(path, arr[i]->name, nl + 1);
		folded_rec(arr[i], path, nl, sizeof(path), o);
		path[0] = 0;
	}
	free(arr);
}

static int max_depth(const struct fnode *n)
{
	int d = 0;

	for (const struct fnode *c = n->child; c; c = c->next) {
		int cd = 1 + max_depth(c);

		if (cd > d)
			d = cd;
	}
	return d;
}

static void xml_escape(FILE *o, const char *s, size_t max)
{
	size_t i = 0;

	for (; *s && i < max; s++, i++) {
		switch (*s) {
		case '&': fputs("&amp;", o); break;
		case '<': fputs("&lt;", o); break;
		case '>': fputs("&gt;", o); break;
		case '"': fputs("&quot;", o); break;
		case '\'': fputs("&#39;", o); break;
		default:
			if ((unsigned char)*s >= 0x20)
				fputc(*s, o);
		}
	}
}

struct svg_ctx {
	FILE *o;
	double scale;
	int height;
	uint64_t grand;
};

static void svg_node(struct svg_ctx *c, const struct fnode *n, double x, int depth)
{
	double w = n->total * c->scale;
	double y;
	size_t k;
	struct fnode **arr;
	uint64_t h;
	int r, g, b;

	if (w < 0.35)
		return;
	y = c->height - BOT_PAD - (depth + 1) * FRAME_H;
	h = hash64(0, n->name, strlen(n->name));
	if (depth == 0) {
		r = 180; g = 180; b = 190;
	} else {
		r = 205 + (int)(h % 50);
		g = 60 + (int)((h >> 8) % 140);
		b = (int)((h >> 16) % 55);
	}
	fprintf(c->o, "<g><title>");
	xml_escape(c->o, n->name, 200);
	fprintf(c->o, " (%llu events, %.2f%%)</title>", (unsigned long long)n->total,
		100.0 * n->total / (c->grand ? c->grand : 1));
	fprintf(c->o, "<rect x=\"%.2f\" y=\"%.0f\" width=\"%.2f\" height=\"%d\" fill=\"rgb(%d,%d,%d)\" rx=\"2\"/>",
		x, y, w, FRAME_H - 1, r, g, b);
	if (w > 36) {
		size_t maxc = (size_t)((w - 6) / 6.6);

		fprintf(c->o, "<text x=\"%.2f\" y=\"%.0f\" font-size=\"11\" font-family=\"monospace\" fill=\"#111\">",
			x + 3, y + 12);
		xml_escape(c->o, n->name, maxc);
		fprintf(c->o, "</text>");
	}
	fprintf(c->o, "</g>\n");

	arr = sorted_children(n, &k);
	for (size_t i = 0; arr && i < k; i++) {
		svg_node(c, arr[i], x, depth + 1);
		x += arr[i]->total * c->scale;
	}
	free(arr);
}

void flame_write_svg(const struct flame *f, FILE *o, const char *title, const char *subtitle)
{
	struct svg_ctx c;
	int depth = max_depth(&f->root);

	c.o = o;
	c.height = TOP_PAD + (depth + 1) * FRAME_H + BOT_PAD;
	c.grand = f->root.total;
	c.scale = f->root.total ? (double)(IMG_W - 2 * X_PAD) / f->root.total : 0;

	fprintf(o, "<?xml version=\"1.0\" standalone=\"no\"?>\n");
	fprintf(o, "<svg version=\"1.1\" width=\"%d\" height=\"%d\" viewBox=\"0 0 %d %d\" xmlns=\"http://www.w3.org/2000/svg\">\n",
		IMG_W, c.height, IMG_W, c.height);
	fprintf(o, "<rect width=\"100%%\" height=\"100%%\" fill=\"#f8f8f4\"/>\n");
	fprintf(o, "<text x=\"%d\" y=\"24\" font-size=\"17\" font-family=\"sans-serif\" fill=\"#111\">", IMG_W / 2 - 200);
	xml_escape(o, title, 120);
	fprintf(o, "</text>\n<text x=\"%d\" y=\"42\" font-size=\"11\" font-family=\"sans-serif\" fill=\"#555\">", IMG_W / 2 - 200);
	xml_escape(o, subtitle, 160);
	fprintf(o, "</text>\n");
	if (f->root.total)
		svg_node(&c, &f->root, X_PAD, 0);
	else
		fprintf(o, "<text x=\"%d\" y=\"%d\" font-size=\"13\" font-family=\"sans-serif\">no events captured</text>\n",
			X_PAD, TOP_PAD + 20);
	fprintf(o, "</svg>\n");
}
