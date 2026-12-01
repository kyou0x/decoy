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
containers.

Tarpit sessions are capped per session (bytes, wall time) and per sensor
(concurrency), and can be disabled globally with `DECOY_TARPIT_ENABLED=false`.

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
