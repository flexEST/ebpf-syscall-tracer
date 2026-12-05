/* SPDX-License-Identifier: MIT */
#ifndef FLAME_H
#define FLAME_H

#include <stdint.h>
#include <stdio.h>

struct flame;

struct flame *flame_new(void);
void flame_free(struct flame *f);
/* Add one sample whose stack is frames[0..n-1] (outermost first). */
void flame_add(struct flame *f, const char *const *frames, int n);
uint64_t flame_total(const struct flame *f);
/* Brendan Gregg "folded stacks" format, compatible with flamegraph.pl. */
void flame_write_folded(const struct flame *f, FILE *o);
/* Self-contained SVG. */
void flame_write_svg(const struct flame *f, FILE *o, const char *title, const char *subtitle);

#endif
