/* SPDX-License-Identifier: MIT */
#ifndef ANOMALY_H
#define ANOMALY_H

#include <stdint.h>
#include "tracer.h"

struct anomaly_cfg {
	double   learn_sec;     /* per-cgroup learning window (default 30)        */
	double   sigma;         /* rate spike threshold in std-devs (default 4)   */
	unsigned min_rate;      /* ignore spikes below this many events/s (50)    */
	unsigned cooldown_sec;  /* suppress identical alerts for this long (60)   */
};

struct alert {
	const char *severity;   /* "low" | "medium" | "high" */
	const char *kind;
	uint64_t    ts_ns;      /* CLOCK_MONOTONIC */
	uint64_t    cgid;
	uint32_t    pid;
	char        comm[COMM_LEN];
	char        msg[320];
};

typedef void (*alert_fn)(void *ctx, const struct alert *a);

struct anomaly;

struct anomaly *anomaly_new(const struct anomaly_cfg *cfg, alert_fn fn, void *ctx);
void anomaly_free(struct anomaly *a);
void anomaly_event(struct anomaly *a, const struct event *e);
/* Call once per second with the current CLOCK_MONOTONIC time. */
void anomaly_tick(struct anomaly *a, uint64_t now_ns);
uint64_t anomaly_alert_count(const struct anomaly *a);

#endif
