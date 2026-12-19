# High-interaction honeynet

The honeynet is optional and **off by default**. When an attacker's session crosses a
configured threshold, Decoy gives that attacker a disposable *cell*: a small fake network
where their commands actually run. The cell is sandboxed with gVisor, has no route to the
internet or to your networks, and holds only watermarked synthetic data and honeytokens.
Everything that happens inside is recorded as host telemetry and joined to the attacker's
session.

High interaction is risky by nature, so the feature **fails closed**. No cell starts until
the mandatory preflight (`decoy doctor --high-interaction`) passes on the dedicated host for
the exact current configuration. Read [ACCEPTABLE_USE.md](../ACCEPTABLE_USE.md) before you
enable it. **Never run it on a production network.**

## What a cell contains

| Role | Container | Purpose |
| --- | --- | --- |
| `web` | `decoy-hn-<key>-web` (`portal`) | Intentionally weak web app (our own code). It leaks its deploy config at `/debug/config` and has a command injection at `/tools/ping`. It is the entry point the trap routes the attacker to. |
| `host` | `decoy-hn-<key>-host` (`app01`) | Internal Linux host with SSH. The SSH sensor relays the attacker here, and it is also reachable from the web app with the leaked credentials. It holds honeytoken files (`~/.aws/credentials`, `~/.pgpass`, notes with canary URLs). |
| `db` | `decoy-hn-<key>-db` (`db01`) | Postgres 16 with watermarked synthetic customers. |
| `dc` | `decoy-hn-<key>-dc` (`dc01`) | Samba AD domain controller with watermarked service accounts. Samba is GPL-3.0 and runs only as a separate container image. |
| `imds` | `decoy-hn-<key>-imds` (`metadata`) | Fake cloud metadata service (IMDSv1 paths plus the IMDSv2 token handshake). It serves only the cell's honeytoken AWS key. |

Cell data is derived per cell with HMAC from the install's lure seed. The same cell always
gets the same data, and two cells never share a watermark, canary id, row reference,
username or key. Every one of these *markers* is stored with the cell. When something
leaks, search for it under **Honeynet → Attribute leaked data**
(`GET /api/v1/workspaces/{id}/honeynet/attribution?value=`) to find the cell, its source
addresses and the session. Canary URLs point at your trap (`/c/<canary_id>/…`). DNS-style
canaries (`<canary_id>.<zone>`) are planted when `DECOY__HONEYNET_CANARY_DNS_ZONE` is set.
If the workspace has an active AWS credentials decoy, the IMDS key is also registered as a
handoff credential on it. Using that key at the trap then alerts and links back to the
session through its `handoff:` lineage.

The cell definition lives in `decoy/honeynet/cell.py`. The controller creates the
containers from it through the Docker Engine API. The reference Compose rendering is
`deployments/honeynet/cell.compose.yml`. Regenerate it with
`decoy honeynet render-cell --template`. Use `--cell-id <uuid>` for a filled-in file for a
manual run.

## Isolation

Every cell container gets the following:

- the sandbox runtime `runsc` (gVisor);
- its own Docker network with `internal: true` and masquerading off, so there is no
  gateway out and no published ports;
- `cap_drop: ALL` plus a short per-role allowlist: none for `web`, `db` and `imds`, and
  the minimum sshd and samba need for `host` and `dc`;
- a non-root user for `web` (uid 10001), `imds` (uid 10001, port 8080, advertised as
  `http://metadata:8080/`) and `db` (the image's `postgres` user). `host` and `dc` run
  as root inside the sandbox (see the threat model);
- `no-new-privileges`, no privileged mode, no host mounts, a private IPC namespace, and
  memory, CPU and PID limits;
- a read-only root filesystem with tmpfs scratch space. The exceptions are the interactive
  `host` and the `dc`, which must write to their own disks. Both are disposable.

The trap and SSH sensors on the honeynet host are the only outside containers joined to a
cell network (`DECOY__HONEYNET_SENSOR_CONTAINERS`). They forward the attacker in, and the
cell can reach nothing else.

The preflight probes the **infrastructure layer**, not only Docker. Its probe container runs
under `runsc` on a *non-internal* bridge network. A pass therefore proves that the host
firewall, VPC or security group blocks the traffic even if Docker's isolation were
misconfigured.

**Optional download-only egress (off by default).** Attackers often fetch tooling. If you
want to observe that, run a forward proxy that you control on the honeynet host, for
example Squid allowing only `GET`/`HEAD`/`CONNECT` to an allowlist of download hosts, with
logging. Set `DECOY__HONEYNET_EGRESS_PROXY_URL` and `DECOY__HONEYNET_EGRESS_PROXY_CONTAINER`.
The `web` and `host` containers then get `HTTP(S)_PROXY`, and the proxy container joins each
cell network. The preflight still requires direct egress to be blocked. The proxy is the
only way out, and you are responsible for what it allows.

**Next step: microVMs.** gVisor intercepts the attacker's syscalls in a user-space kernel.
A microVM (Kata Containers with Firecracker or Cloud Hypervisor) adds a hardware
virtualization boundary. The controller only needs the runtime name: `kata`, `kata-fc` and
`kata-qemu` are accepted as sandbox runtimes (`DECOY__HONEYNET_RUNTIME`). That path has not
been exercised yet and is the planned hardening step.

## Operator setup

You need a **dedicated host** (VM or bare metal) in its own network segment and, in the
cloud, its own account or project. Do not use a host that runs anything else. Do not use a
host with a route to production.

1. **Install Docker and gVisor** on the honeynet host. Follow
   [gvisor.dev/docs/user_guide/install](https://gvisor.dev/docs/user_guide/install/), then
   run `sudo runsc install` and restart Docker. Check it with
   `docker run --rm --runtime=runsc hello-world`.
2. **Mark the host as dedicated and harden the daemon.** Merge
   `deployments/honeynet/docker/daemon.json` into `/etc/docker/daemon.json`. It sets the
   `decoy.honeynet=dedicated` label and the runsc runtime with the Falco pod-init config.
   Restart Docker.
3. **Block egress at the infrastructure layer.** Container networks on this host must not
   reach the internet, `169.254.169.254` or your networks. Use a security group or NACL
   without outbound rules (except to the Decoy API for the sensors), or host firewall rules
   in the `DOCKER-USER` chain. On AWS also set IMDSv2 with hop limit 1, or disable IMDS for
   the instance. Never expose the Docker API to container networks. If the control plane
   reaches Docker over TCP, use mutual TLS on 2376 and allow it only from the control plane.
4. **Build the images** on the host:
   `docker compose -f deployments/honeynet/images.compose.yml build`. Base images are pinned
   by digest. If you push to a registry, set `DECOY__HONEYNET_IMAGE_*` to `name@sha256:…`.
5. **Run sensors on the host.** Run a trap and an SSH sensor there (`docs/deploy/`), and list
   their container names in `DECOY__HONEYNET_SENSOR_CONTAINERS`. Point the public decoy
   hostnames or ports you want to escalate at them.
6. **Start host telemetry.** Enroll a sensor of kind `honeynet` (Sensors → Enroll) and put
   its token in `DECOY_SENSOR_TOKEN_HONEYNET`. Generate the runsc/Falco link with
   `docker run --rm falcosecurity/falco:0.45.2 falco --gvisor-generate-config=/run/falco/gvisor.sock > /etc/falco/runsc-pod-init.json`,
   then run `docker compose -f deployments/honeynet/telemetry.compose.yml up -d`.
7. **Configure the control plane.** In `.env`, which is read by both api and worker:
   - `DECOY__HONEYNET_DOCKER_HOST` (+ TLS files when remote);
   - `DECOY__HONEYNET_EGRESS_TARGETS`: one or more `ip:port` outside your networks that
     would answer if egress were open, for example a public DNS resolver on 53 or your own
     server on 443;
   - `DECOY__HONEYNET_PRODUCTION_CIDRS` and, for each CIDR, at least one
     `DECOY__HONEYNET_PRODUCTION_TARGETS` `ip:port` that answers from production;
   - the triggers and limits (`.env.example` lists every setting).
8. **Run the preflight:** `docker compose exec worker decoy doctor --high-interaction`
   (or `python -m decoy.cli doctor --high-interaction`). Every check prints PASS or FAIL
   with the reason. The result is stored with a timestamp and the config hash, and the exit
   code is non-zero on any failure.
9. **Enable:** set `DECOY__HONEYNET_ENABLED=true` and restart the worker. The Honeynet page
   shows whether cells are allowed, the latest preflight with every check, and the cells.

### Preflight checks

| Check | Passes when |
| --- | --- |
| Sandbox runtime | the configured runtime is a sandbox (`runsc`, or a `kata*` runtime), is registered in the daemon, and ran the probe container |
| Dedicated host | the daemon carries `DECOY__HONEYNET_NODE_LABEL` |
| Real IMDS unreachable | the probe gets no answer from `169.254.169.254:80` (a TCP reset counts as an answer) |
| Egress blocked | no configured egress target answers; targets must be `ip:port` literals so DNS failures cannot fake a pass |
| No route to production | every production CIDR has a target inside it and none answers |
| Docker API not exposed | no cell container has host mounts or privileged mode, the Docker socket paths do not exist in the probe, and ports 2375/2376 on the bridge gateway do not answer |

Changing any `DECOY__HONEYNET_*` setting changes the config hash and closes the gate until
the preflight passes again. Once a preflight has passed, the controller re-runs it every
`DECOY__HONEYNET_PREFLIGHT_RERUN_SECONDS` (6 h). A run older than
`DECOY__HONEYNET_PREFLIGHT_MAX_AGE_SECONDS` (24 h) no longer counts. Whenever the gate
closes, every running cell is torn down.

## How allocation and routing work

- The controller runs in the engine worker every `DECOY__HONEYNET_SWEEP_SECONDS`. One
  replica at a time holds a Redis lock, and a unique index allows one live cell per actor.
- A session qualifies when it is active, was seen in the last
  `DECOY__HONEYNET_TRIGGER_WINDOW_SECONDS`, is not a known actor or background noise, and
  either used an L3 handoff credential (`DECOY__HONEYNET_TRIGGER_ON_L3_USE`) or reached
  `DECOY__HONEYNET_TRIGGER_MALICIOUS`. No LLM takes part in the decision.
- At most `DECOY__HONEYNET_MAX_CELLS` cells run at once (per honeynet host). A cell stops
  after `DECOY__HONEYNET_CELL_TTL_SECONDS`, after `DECOY__HONEYNET_IDLE_SECONDS` without
  activity from its attacker, or on demand (**Stop** in the UI, or
  `POST …/honeynet/cells/{id}/stop`).
- Running cells appear as `honeynet_routes` in the sensor config. The trap reverse-proxies
  every HTTP request from a routed source to the cell web app. The SSH sensor relays the raw
  TCP connection to the cell host. If the cell is unreachable (stopped, crashed, not yet
  attached), the sensor serves the normal low-interaction decoy instead. Sensors stop routing
  at the route's expiry even before their next config pull. Routing changes take effect at
  the next config pull (30 s by default).
- Events of a cell (proxied requests, SSH relays, host telemetry) carry `cell_id`. The
  engine joins them to the session of the attacker the cell belongs to, so they also join
  that session's operation.

## Host telemetry

Falco (Apache-2.0) watches the cells and writes JSON alerts. Because cells run under gVisor,
Falco uses its **gVisor engine**: runsc streams the sandboxed syscalls to Falco (kernel
probes and eBPF cannot see inside gVisor). The rules in
`deployments/honeynet/falco/decoy_honeynet_rules.yaml` emit:

| Decoy action | Falco rule |
| --- | --- |
| `process.exec` | every program started in a cell |
| `file.read` | reads of account and credential material (`/etc/shadow`, homes, `.ssh`, `.aws`, samba private dir, `.pgpass`) |
| `net.flow` | outbound connects from cell containers, and connections accepted by the fake IMDS |

The `honeynet` sensor (`sensors/cmd/hostfwd`, image target `hostfwd`) follows the file. It
keeps only containers of running cells, sets the source to the attacker's address and the
`cell_id`, caps events per cell per second (`DECOY_HOSTFWD_MAX_EVENTS_PER_SEC`, default 50)
and sends them through the signed ingest API as protocol `host`. It also maps Tetragon
(Apache-2.0) export records (`DECOY_HOSTFWD_SOURCE=tetragon`, policy in
`deployments/honeynet/tetragon/`). Tetragon is eBPF-based, so use it only where it sees the
cell's own kernel, for example inside a Kata guest.

Built-in rules on host events:

| Rule | Fires on |
| --- | --- |
| `honeynet-credential-file-read` | credential or key material read inside a cell (T1552.001, T1003) |
| `honeynet-lateral-movement` | a connect to SSH/Kerberos/SMB/LDAP/RDP/Postgres/WinRM ports, or a remote-access tool started (T1021) |
| `honeynet-imds-access` | a connect to `169.254.169.254` or to the cell's fake metadata service (T1552.005) |

Zeek on the cell bridges and TTY capture (`runsc --strace`, or `script` in the host image)
are optional. Neither is wired to Decoy events. If you add them, keep their logs on the
honeynet host and treat them as evidence.

## Threat model

| Threat | Mitigation |
| --- | --- |
| Sandbox escape to the honeynet host | gVisor user-space kernel, dropped capabilities, no-new-privileges, non-root where possible, resource limits; dedicated host with nothing of value; microVM as the next layer |
| Pivot from a cell to the internet or third parties (hack-back by proxy, abuse) | internal networks and infrastructure egress block, both verified by the preflight; optional proxy is download-only and operator-controlled |
| Pivot to production | dedicated segment and account; production probe targets must be unreachable |
| Theft of real cloud credentials | real IMDS unreachable (checked); the fake IMDS serves honeytokens only |
| Control of the Docker daemon from a cell | no socket mount, no host mounts, Docker TCP ports unreachable from cell networks (checked) |
| Attacker learns it is a honeypot | accepted: realism is best effort; per-cell data avoids identical cross-install tells |
| Telemetry flooding | per-cell event cap in the forwarder; PID/memory/CPU limits in the cell |
| Fail-open after config drift | config hash bound to the preflight; periodic re-run; gate closes and tears cells down |
| Root inside the `host` and `dc` containers | accepted, scoped exception: sshd must authenticate the per-cell user by password (shadow access, privilege separation) and Samba provisions and serves the AD domain as root. Both run under gVisor with capabilities cut to a short allowlist, no-new-privileges, no host mounts and no egress, and the cell is disposable. These are the only two images exempt from Trivy's non-root check (`DS-0002`, path-scoped in `.trivyignore.yaml`); every other cell image runs non-root |

Some limits are known. The literal address `169.254.169.254` is not served inside cells,
because Docker refuses overlapping subnets across concurrent cells. The fake IMDS is
advertised through `AWS_EC2_METADATA_SERVICE_ENDPOINT` and the AWS config files, and any
attempt on the real address is detected and alerted. Cell images have not been run end to
end in CI, which has no Docker and no gVisor.

## Teardown

- Stop one cell: **Stop** on the Honeynet page, or
  `docker compose exec worker decoy honeynet teardown --cell <key>`.
- Turn the feature off: set `DECOY__HONEYNET_ENABLED=false`, then run
  `decoy honeynet teardown --all` to remove live cells and restart the worker.
- The controller also removes orphan containers labelled `decoy.honeynet.cell` that have no
  live cell row, for example after a crash mid-allocation.
- Removing a cell deletes its containers, anonymous volumes and network. Telemetry, events,
  sessions and the cell row (watermark and markers for attribution) stay in Decoy.
