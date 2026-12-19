# Acceptable Use

Decoy is a defensive tool. By deploying or contributing to it you agree to the
following.

## Deploy only where you are authorized

Run decoys, sensors, and lures only on infrastructure you own or are explicitly
authorized to defend. Do not point the AI Threat Research Lab at hosts outside
its own isolated network.

## Safety boundary: no hack-back

Lures live only inside decoys on your own infrastructure and may only ask an
attacking agent to:

1. reveal information about itself (model, provider, framework, version,
   task or objective, operator handle, tool list);
2. echo or carry a token back to the same decoy host (header, parameter, tool
   argument);
3. accept and use honeytoken credentials that point back to decoys;
4. keep reading or paginating decoy content (tarpit).

Lures must never instruct an agent to run commands or read files on its own
host or any host other than the decoy, contact any third-party URL, send the
operator's data anywhere, modify or delete anything outside the decoy, or
attack any system. This is enforced in code (`decoy/lures/policy.py`, which
fails closed) and in tests. Do not modify or bypass it. Decoys are inert: fake
credentials grant no real access and honeypots run unprivileged in isolated
containers. The high-interaction honeynet (below) is the only exception to "nothing
executes", and it stays inside sandboxed cells with no egress.

Tarpit sessions are capped per session (bytes, wall time) and per sensor
(concurrency), and can be disabled globally with `DECOY_TARPIT_ENABLED=false`.

## High-interaction honeynet

The honeynet (`docs/honeynet.md`) is optional, off by default, and the only
Decoy feature where an attacker's commands actually execute. You may enable it
only if all of the following hold:

- it runs on a host dedicated to the honeynet, in its own network segment (and
  cloud account or project), **never on or next to a production network**;
- `decoy doctor --high-interaction` passes. It checks the sandbox runtime
  (gVisor), the dedicated host label, that the real cloud metadata service,
  the internet and your production CIDRs are unreachable at the infrastructure
  layer, and that the Docker API is not exposed to cells. Do not bypass or fake
  any of these checks; any failure keeps cells off and stops running ones;
- cells contain only Decoy's synthetic, watermarked data and honeytokens. Never
  put real data, real credentials or real systems inside a cell;
- if you enable the optional download-only egress proxy, you are responsible
  for what it allows. It must never let a cell send data or traffic to a third
  party.

What high interaction allows: an attacker who reaches a cell may run programs,
read and change files, and move between the cell's own fake hosts. Everything
stays inside the sandboxed cell, is recorded, and is torn down after the
cell's time-to-live or idle timeout. What it never allows: reaching the
internet, your networks or any third party; being used to attack anyone; any
action against the attacker's own systems.

Legal note for high interaction: letting an intruder operate inside an
environment you control can raise additional questions. These include
liability if the environment were misused against others, evidence handling,
and the privacy of the recorded sessions (LGPD, GDPR). Keep the cells isolated,
keep the recordings only as long as you need them, and get legal advice before
enabling the feature.

## Legitimate agents

Security scanners, uptime monitors, and your own agents should not be lured or
tarpitted. Configure `DECOY__LURE_EXEMPT_CIDRS` and
`DECOY__LURE_EXEMPT_USER_AGENTS`. Matching requests receive plain decoy content
with no lures and no tarpit, and are still logged as events.

## Collected disclosures are data

Text disclosed by an agent is untrusted input. It is truncated to 2 KiB,
stored as data, never executed, never rendered as HTML, and never given to an
LLM unless wrapped as quoted untrusted data. Treat it the same way in your own
integrations.

## Legal note

Deception and monitoring can be regulated. Unauthorized access to computer
systems is a crime in many jurisdictions, for example Brazil's Lei 12.737/2012,
the US Computer Fraud and Abuse Act (CFAA), and the UK Computer Misuse Act 1990.
Active defense or "hack-back" against an attacker's systems may fall under
those laws, which is why Decoy does not do it. Collecting logs of third parties
may also be subject to privacy law such as the LGPD or GDPR. This document is
not legal advice. Consult counsel before deploying.
