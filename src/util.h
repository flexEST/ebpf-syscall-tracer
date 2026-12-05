/* SPDX-License-Identifier: MIT */
#ifndef UTIL_H
#define UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Fixed-capacity open-addressing hash table, u64 -> u64. No deletion. */
struct ht_ent { uint64_t key, val; };
struct ht { struct ht_ent *e; size_t cap, n; };

int  ht_init(struct ht *h, size_t cap_pow2);
void ht_free(struct ht *h);
/* NULL if absent */
struct ht_ent *ht_find(struct ht *h, uint64_t key);
/* Find or insert. *created set to 1 on insert. NULL if table is full. */
struct ht_ent *ht_insert(struct ht *h, uint64_t key, int *created);

uint64_t hash64(uint64_t seed, const void *data, size_t len);
uint64_t mono_ns(void);

/* Writes a JSON-escaped copy of s (without quotes) to f. */
void json_escape(FILE *f, const char *s);
/* Same, into a buffer (always NUL-terminated). */
void json_escape_buf(char *dst, size_t n, const char *s);

#endif
