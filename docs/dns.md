# DNS canaries

Decoy can run an authoritative DNS server for a zone you own and delegate to it,
for example `canary.example.com`. When the zone is set, every decoy's material
embeds a host name `<canary_id>.<zone>`. Looking up that name raises an alert,
even if nothing ever connects anywhere. The DNS sensor is off by default.

The sensor answers only for your zone and never recurses. Its answers are inert:
it is never a C2 server and never points anything at a third party.

## Set it up

1. **Pick a zone you control.** Use a subdomain of a domain you own, for example
   `canary.example.com`. It can be dedicated to Decoy. Do not use a zone that
   serves anything else: every name inside it belongs to the sensor.
2. **Set the zone in Decoy.** In Settings > General > DNS canaries, enter the
   zone. You can also send `PUT /api/v1/workspaces/{id}/dns-settings` with
   `{"zone": "canary.example.com"}` (workspace admin). An empty zone turns DNS
   canaries off.
3. **Enroll a DNS sensor.** In Sensors, enroll one of kind `dns` and keep the
   `ds_...` token.
4. **Run the sensor.** Pick one:
   - Compose: set `DECOY_SENSOR_TOKEN_DNS`, then run
     `docker compose --profile dns up -d dns`.
   - Helm: set `dns.enabled=true` and `secrets.sensorTokenDns`, with
     `dns.service.type=LoadBalancer`.
   - Standalone: `/opt/decoy/dns`. See [deploy/sensor-binary.md](deploy/sensor-binary.md).

   The process listens on UDP and TCP 5353. Publish it on port 53 of a public
   address.
5. **Delegate the zone.** At the DNS provider of the parent domain
   (`example.com`), add NS records for the zone. If the name server sits inside
   the zone, add glue too:

   ```text
   canary.example.com.      3600 IN NS ns1.canary.example.com.
   ns1.canary.example.com.  3600 IN A  192.0.2.53   ; the sensor's public address
   ```

   Set `DECOY_DNS_NS_A` (and `DECOY_DNS_NS_AAAA`) to the same address, so the
   sensor answers for its own name server host. Use `DECOY_DNS_NS` if the host
   is not `ns1.<zone>`.
6. **Check it:** `dig @192.0.2.53 <canary_id>.canary.example.com A` returns
   `NOERROR` with the `aa` flag. The event shows on the decoy and in a session
   within seconds.

Artifacts render the canary from the current zone, so existing decoys get it
the next time you download their artifact. Rotating is not needed.

## What goes into decoy material

When a zone is set, every generator adds one host name next to the existing
material. Nothing is replaced, so files stay valid. With no zone set, the
material does not change.

| Decoy type | Added |
| --- | --- |
| `url_canary` | second link in `canary.txt`, 1x1 image in `canary.html` |
| `api_token` | `API_FAILOVER_URL` in `.env` |
| `aws_credentials` | `dr` profile whose `endpoint_url` is the canary host |
| `db_credentials` | `DATABASE_REPLICA_URL` |
| `kube_secret` | `failover-url` key |
| `document` | `FAILOVER_URL` (env) or a "Failover" line (Markdown) |
| `http_app`, `rest_api` | backup / mirror URL |
| `ssh_service` | `Host <name>-dr` block |
| `mcp_server` | second `<name>-replica` server |

The decoy detail page shows the canary host name.

## Answers

| Query | Answer |
| --- | --- |
| Outside the zone (any name you do not own) | `REFUSED`, no record, no event |
| Zone apex, `SOA` / `NS` | the SOA and the NS host |
| Name with a canary label (`<canary>.<zone>`, `www.<canary>.<zone>`), `A` / `AAAA` | `DECOY_DNS_ANSWER_A` / `_AAAA` if set, else `NOERROR` with no address |
| Name with a canary label, `TXT` | one empty string |
| `ANY` | at most one record (RFC 8482) |
| `AXFR` / `IXFR` | `REFUSED` (no zone transfers) |
| Any other name in the zone | `NXDOMAIN` |

Every answer is authoritative (`aa`), never recursive (`ra` = 0), and has a TTL
of `DECOY_DNS_TTL` (60 s). Leave the A/AAAA answers empty unless you own an
address that serves nothing. An empty answer already proves the lookup, and
nothing can connect anywhere. UDP answers larger than the client's EDNS size
(at most 1232 bytes) come back truncated, so the resolver retries over TCP.
Queries that are themselves responses, or that cannot be parsed, are dropped.

## Events and detections

Every query inside the zone emits a `dns.query` event:
`dns{qname, qtype, labels, rcode, resolver_ip, ecs}`.

- `qname` is lowercased. Non-printable bytes appear as `\DDD`.
- `labels` are the labels left of the apex.
- The event is mapped to a decoy when one label is an active decoy's canary id.
- Unknown names are recorded without a decoy, for tunneling analysis.

**Sessions.** A DNS session is one recursive resolver plus one zone apex. The
source address of a DNS query is almost always the victim's or attacker's
resolver (often a public one), not the actor. Decoy therefore:

- never adds it to the session's source addresses;
- never extracts it as an IOC;
- never sends it to block feeds or response connectors.

The EDNS Client Subnet (`ecs`), when the resolver sends one, is the best hint
of the client network.

**Rules.**

- `dns-canary-resolved` (high; T1071.004, T1590.002): a canary name was
  resolved. Only someone who read and used the planted material knows that
  name. It counts as decoy use (`dns_canary`): known-actor policies and rule
  exceptions never suppress it.
- `dns-tunneling-suspected` (high; T1071.004, T1048): a session sent at least
  10 queries into the zone and matches at least one of these:

  | Pattern | Thresholds |
  | --- | --- |
  | Encoded labels | mean label entropy ≥ 3.5 bits/char, mean subdomain length ≥ 24, at least 5 unique names |
  | Bulk record types | TXT/NULL share ≥ 50 % with at least 10 unique names |
  | Unknown names | NXDOMAIN share ≥ 80 % with at least 50 unique names |
  | Beaconing | interval coefficient of variation ≤ 0.2 over at least 8 query bursts, with at least 8 unique names |

  Queries less than 1 s apart count as one burst. The decoy zone holds only
  canary names, so this traffic has no legitimate source.

The underlying session features are recomputed from events on every new event
and shown with the session:

- `dns_query_count`, `dns_canary_resolutions`, `dns_unique_subdomains`
- `dns_label_entropy_mean` / `_max`, `dns_label_length_max`,
  `dns_subdomain_length_mean`
- `dns_txt_null_ratio`, `dns_nxdomain_ratio`, `dns_interval_cv`

## Rate limits

Each source prefix (IPv4 /24, IPv6 /56) gets `DECOY_DNS_RATE_LIMIT` queries per
second (default 20) with bursts of `DECOY_DNS_RATE_BURST` (default 40).
Queries over the limit are dropped silently and emit no event. This keeps the
sensor useless for reflection and amplification and bounds the event volume.

The sensor tracks at most 65,536 prefixes. Beyond that, new sources are dropped
until idle entries expire after a minute, so under a spoofed flood the limit
fails closed. TCP accepts at most 64 connections at once, 32 queries per
connection, and 10 s idle. A tunnel that sends faster than the limit is
recorded only up to the limit. Raise the limit on a dedicated lab range if you
need every query.

## Privacy

- The sensor sees only what recursive resolvers send: the query name and type,
  the resolver address and, if the resolver adds it, a truncated client subnet
  (ECS). It never sees the client's own address otherwise.
- Out-of-zone queries are refused and not recorded.
- Query names are attacker-controlled data. They are stored escaped, rendered as
  text, never resolved or fetched by the platform, and redacted like other event
  data in LLM narratives.
- Resolver addresses stay in raw events for investigation only. They never
  become indicators, block-list entries or connector actions, because blocking
  a shared resolver would hit unrelated users.
