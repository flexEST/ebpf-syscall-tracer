# ebpf-syscall-tracer

A Linux CLI that traces **file**, **network** and **`execve`** syscalls per **container / cgroup** in real time using eBPF (libbpf). It writes **flamegraphs** and raises **anomaly alerts** — with **no ptrace**: the tracees are never stopped or attached to.

Illustrative output:

```
$ sudo ebpf-syscall-tracer -C web-1 --learn 20 -F web.svg
scope: web-1 -> /sys/fs/cgroup/system.slice/docker-3f2a1b9c4d5e….scope
TIME            CGROUP                 COMM               PID   UID SYSCALL  DETAIL
14:02:11.120391 docker:3f2a1b9c4d5e    nginx             1843     0 open     /etc/nginx/nginx.conf [O_RDONLY]
14:02:11.120877 docker:3f2a1b9c4d5e    nginx             1843     0 bind     0.0.0.0:80
14:02:19.552310 docker:3f2a1b9c4d5e    sh                2210     0 execve   /bin/sh -c id
14:02:19.553117 \e[1;31mALERT\e[0m [high] credential_file_access (docker:3f2a1b9c4d5e): cat[2214] touched /etc/shadow
```

## Why it is cheap

* Hooks the stable `syscalls:sys_enter_*` tracepoints. Runs in-kernel, filters in-kernel (by cgroup and syscall class) and ships fixed-size records through a BPF ring buffer.
* Per-container scoping uses `bpf_current_task_under_cgroup`, so a container's child cgroups are included automatically.
* Nothing is `SIGSTOP`ped, nothing is `PTRACE_SEIZE`d, and no seccomp filter is installed in the target.
* The tracer excludes itself from tracing. If the ring buffer fills up, events are dropped and counted (reported in the exit summary) instead of slowing the workload down.

## What is traced

| Class (`-t`) | Syscalls | Captured |
|---|---|---|
| `exec` | `execve`, `execveat` | binary path, `argv[1..3]` (32 bytes each), execveat flags |
| `file` | `openat`, `openat2`, `unlinkat` | path, open flags (access mode, `O_CREAT`, `O_TRUNC`, `O_APPEND`) |
| `net` | `connect`, `bind`, `accept`, `accept4` | IPv4 / IPv6 address + port, or `AF_UNIX` path (accept is read on exit) |

Every event also carries: timestamp, pid/tid, uid, `comm`, and the cgroup id (resolved to a label such as `docker:<12-hex>`, `containerd:…`, `crio:…`, `podman:…` or the systemd unit).

Paths are the strings passed to the syscall; relative paths are not resolved against the cwd.

## Build

Requirements: Linux ≥ 5.8 (ring buffer), `clang`, `libbpf-dev` (≥ 0.7 recommended), `libelf-dev`, `zlib1g-dev`, `bpftool`, `make`, `gcc`. No `vmlinux.h` / BTF-dependent CO-RE is needed at build time.

```sh
# Debian / Ubuntu
sudo apt install clang llvm libbpf-dev libelf-dev zlib1g-dev linux-libc-dev \
                 linux-tools-common linux-tools-generic make gcc
# if `bpftool` is not on PATH, point at it, e.g.:
#   make BPFTOOL=/usr/lib/linux-tools/$(uname -r)/bpftool

make            # -> build/ebpf-syscall-tracer
make test       # unit tests (no privileges needed)
make test-smoke # end-to-end test (needs root)
sudo make install   # /usr/local/bin
```

On Fedora: `dnf install clang libbpf-devel elfutils-libelf-devel zlib-devel bpftool`. On Debian 12+/Arch the `bpftool` package exists.

## Usage

```
sudo ebpf-syscall-tracer [options]

Scope:
  -c, --cgroup PATH        only this cgroup v2 (and children); repeatable
  -C, --container ID|NAME  only this container (id prefix, or name via docker/podman inspect); repeatable
  -t, --trace LIST         exec,file,net,open,unlink,connect,bind,accept   (default exec,file,net)
  -d, --duration SEC       stop after SEC seconds

Output:
  -j, --json               JSON lines
  -q, --quiet              suppress per-event output (alerts still print)
  -F, --flamegraph FILE    SVG flamegraph on exit
      --folded FILE        folded stacks on exit (works with Brendan Gregg's flamegraph.pl)
      --alerts FILE        append alerts as JSON lines

Anomaly detection:
      --no-anomaly   --learn SEC (30)   --sigma K (4)   --min-rate N (50)   --cooldown SEC (60)
```

Examples:

```sh
sudo ebpf-syscall-tracer                                  # everything on the host
sudo ebpf-syscall-tracer -C nginx -t net                  # one container, network only
sudo ebpf-syscall-tracer -c system.slice/ssh.service -j   # a systemd unit, JSON
sudo ebpf-syscall-tracer -q -d 60 -F host.svg             # 60 s profile -> flamegraph
sudo ebpf-syscall-tracer -j --alerts /var/log/sc-alerts.jsonl | jq 'select(.type=="alert")'
```

### Kubernetes

Pods are just cgroups: find the container's cgroup directory under `/sys/fs/cgroup/kubepods.slice/...` and pass it with `-c`. Run the tracer on the node (a privileged DaemonSet with `hostPID` and `/sys/fs/cgroup` + `/sys/kernel/tracing` mounted should work; not tested here).

## Flamegraphs

`-F out.svg` renders a self-contained SVG (hover for counts and percentages). The stack is
`cgroup > comm > syscall > target`, where target is:

* `exec`: the binary path
* `open`/`unlink`: first three path components, then the remainder (`/proc/<pid>` is collapsed)
* `connect`/`bind`/`accept`: address, then port

Width is the number of events. `--folded out.folded` writes the same data as folded stacks, so you can also run `flamegraph.pl out.folded > out.svg` or load it into speedscope. See [`docs/example-flamegraph.svg`](docs/example-flamegraph.svg).

## Anomaly detection

Runs in userspace on the event stream. Alerts print on stdout (JSON objects with `"type":"alert"` in `--json` mode) and optionally to `--alerts FILE`. Identical alerts are suppressed for `--cooldown` seconds.

**Baseline learning (per cgroup).** For the first `--learn` seconds after a cgroup is first seen, the tracer only learns. Afterwards:

| kind | severity | trigger |
|---|---|---|
| `new_exec` | low | binary never executed before in this cgroup |
| `new_connect` | medium | first non-loopback IP:port destination in this cgroup |
| `new_listener` | medium | first `bind` to a port in this cgroup |

**Rate spikes (per cgroup × syscall class).** EWMA mean/variance of events per second; `rate_spike` (medium) fires when a second exceeds `mean + sigma × stddev` (stddev floored at 25% of the mean) and at least `--min-rate` events/s. Anomalous seconds do not update the baseline.

**Static rules (always on, not subject to learning).**

| kind | severity | trigger |
|---|---|---|
| `exec_from_tmp` | high | exec from `/tmp`, `/var/tmp`, `/dev/shm` |
| `fileless_exec` | high | `execveat(AT_EMPTY_PATH)` or exec of `/proc/*/fd/*` (memfd) |
| `credential_file_access` | high | `/etc/shadow`, `/etc/gshadow` |
| `ssh_key_access` / `ssh_authorized_keys_write` | high | `~/.ssh/id_*`; write-open of `authorized_keys` |
| `cloud_credentials_access` | high | `.aws/credentials` |
| `container_socket_access` | high | `docker.sock`, `containerd.sock` (open or `AF_UNIX` connect) |
| `process_memory_access` / `kernel_memory_access` | high | `/proc/<pid>/mem`, `/proc/kcore`, `/dev/mem`, `/dev/kmem` |
| `ld_preload_tamper` | high | write-open of `/etc/ld.so.preload` |
| `suspicious_port` | medium | connect to a non-local address on 1337, 4444, 6667, 31337 |
| `k8s_serviceaccount_token`, `sudoers_access`, `cron_write`, `systemd_unit_write` | medium | as named |

Rules live in the `rules[]` table in `src/anomaly.c` — adding one is a one-line change.

These are heuristics for triage, not a security boundary: expect to tune them (e.g. `sshd` legitimately reads `/etc/shadow`).

## Limitations

* **Entry-time capture.** Paths, argv and sockaddrs are read from user memory at syscall entry (`sys_enter_*`). Like all tracepoint-based tracers this is subject to time-of-check/time-of-use races (a malicious process can change the buffer after the probe reads it) and a read can fail if the page is not resident (the field is then empty). Treat it as observability, not enforcement.
* Return codes are not recorded (except that failed `accept` calls are skipped). A traced `connect` may have failed.
* The legacy `open`/`creat` syscalls and `sendto`/`sendmsg` destinations are not traced.
* Only the first three arguments after `argv[0]`, 32 bytes each, are captured.
* Needs a mounted tracefs (`mount -t tracefs nodev /sys/kernel/tracing`) and cgroup v2 for `-c/-C`.
* Per-container labels are resolved by scanning the cgroup tree; a container that already exited by the time its first event is processed shows up as `cgid:<id>`.
* Tested on x86_64 (Ubuntu 24.04, kernel 6.x). aarch64 should work (syscalls missing on the arch are skipped with a note) but is untested.

## Layout

```
src/tracer.bpf.c   eBPF programs (tracepoints, cgroup filter, ring buffer)
src/tracer.h       event struct shared with userspace
src/main.c         CLI, output formatting, event loop
src/cgroup.c       cgroup id <-> path <-> container label, container lookup
src/anomaly.c      baselines, rate spikes, static rules
src/flame.c        folded stacks + SVG renderer
tests/unit.c       unit tests (hash table, labels, flamegraph, anomaly engine)
tests/smoke.sh     end-to-end test against the real kernel
```

## License

MIT (see `LICENSE`). The BPF object declares `Dual MIT/GPL` so it may use GPL-only helpers.
