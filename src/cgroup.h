/* SPDX-License-Identifier: MIT */
#ifndef CGROUP_H
#define CGROUP_H

#include <stddef.h>
#include <stdint.h>

/* Locate the cgroup v2 mount. Returns 0 on success, -1 if there is none. */
int cg_init(void);
const char *cg_root(void);

/* Human label for a cgroup id: "docker:3f2a1b9c4d5e", "system.slice/ssh.service", ... */
void cg_label(uint64_t id, char *out, size_t n);
/* Full path of a cgroup id (relative to the cgroup root), "" if unknown. */
void cg_path(uint64_t id, char *out, size_t n);

/* Resolve a user supplied cgroup path (absolute, or relative to cgroup root). */
int cg_resolve_path(const char *spec, char *abs_out, size_t n, uint64_t *id);
/* Resolve a container id (hex prefix) or name (via docker/podman inspect). */
int cg_find_container(const char *spec, char *abs_out, size_t n, uint64_t *id);

/* Derive a label from a cgroup path relative to the root (exposed for tests). */
void cg_make_label(const char *rel, char *out, size_t n);

#endif
