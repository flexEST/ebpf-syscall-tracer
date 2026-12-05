// SPDX-License-Identifier: MIT
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "util.h"

static inline uint64_t mix64(uint64_t x)
{
	x ^= x >> 33;
	x *= 0xff51afd7ed558ccdULL;
	x ^= x >> 33;
	x *= 0xc4ceb9fe1a85ec53ULL;
	x ^= x >> 33;
	return x;
}

uint64_t hash64(uint64_t seed, const void *data, size_t len)
{
	const unsigned char *p = data;
	uint64_t h = 1469598103934665603ULL ^ seed;

	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return mix64(h);
}

uint64_t mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

int ht_init(struct ht *h, size_t cap)
{
	h->cap = cap;
	h->n = 0;
	h->e = calloc(cap, sizeof(*h->e));
	return h->e ? 0 : -1;
}

void ht_free(struct ht *h)
{
	free(h->e);
	h->e = NULL;
	h->cap = h->n = 0;
}

struct ht_ent *ht_find(struct ht *h, uint64_t key)
{
	if (!key)
		key = 1;
	size_t i = mix64(key) & (h->cap - 1);

	while (h->e[i].key) {
		if (h->e[i].key == key)
			return &h->e[i];
		i = (i + 1) & (h->cap - 1);
	}
	return NULL;
}

struct ht_ent *ht_insert(struct ht *h, uint64_t key, int *created)
{
	if (!key)
		key = 1;
	size_t i = mix64(key) & (h->cap - 1);

	while (h->e[i].key) {
		if (h->e[i].key == key) {
			if (created)
				*created = 0;
			return &h->e[i];
		}
		i = (i + 1) & (h->cap - 1);
	}
	if ((h->n + 1) * 4 > h->cap * 3)
		return NULL;
	h->e[i].key = key;
	h->e[i].val = 0;
	h->n++;
	if (created)
		*created = 1;
	return &h->e[i];
}

void json_escape(FILE *f, const char *s)
{
	for (; *s; s++) {
		unsigned char c = *s;

		switch (c) {
		case '"':  fputs("\\\"", f); break;
		case '\\': fputs("\\\\", f); break;
		case '\n': fputs("\\n", f); break;
		case '\r': fputs("\\r", f); break;
		case '\t': fputs("\\t", f); break;
		default:
			if (c < 0x20 || c == 0x7f)
				fprintf(f, "\\u%04x", c);
			else
				fputc(c, f);
		}
	}
}

void json_escape_buf(char *dst, size_t n, const char *s)
{
	size_t o = 0;

	if (!n)
		return;
	for (; *s && o + 7 < n; s++) {
		unsigned char c = *s;

		if (c == '"' || c == '\\') {
			dst[o++] = '\\';
			dst[o++] = c;
		} else if (c < 0x20 || c == 0x7f) {
			o += snprintf(dst + o, n - o, "\\u%04x", c);
		} else {
			dst[o++] = c;
		}
	}
	dst[o] = 0;
}
