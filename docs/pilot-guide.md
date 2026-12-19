# Pilot guide

A pilot puts a few decoys where attackers (human, scripted or AI agents) would look,
runs them for four to eight weeks and checks whether Decoy finds what your other tools
miss, without noise and without hurting anyone's privacy.

## 1. Scope

- One workspace, the [Starter profile](deploy/profiles.md) on one small VM, Postgres as
  the only store.
- 5-15 decoys: honeytokens in places an intruder or agent reads (CI variables, a wiki
  page, a repository, a vault path), one HTTP or MCP decoy reachable from the internal
  network, optionally one internet-facing trap to see scanner and agent traffic.
- One integration for alerts (Slack, email webhook, SIEM).
- A named owner in the security team and a named privacy contact (DPO / encarregado).

## 2. Setup checklist

1. Deploy with `deployments/profiles/starter/` ([Compose](deploy/compose.md) or
   [Helm](deploy/helm.md)), set `DECOY__ALLOW_REGISTRATION=false` after the first account.
2. Run the [benchmark](deploy/benchmark.md) once with `--rate` at your expected sustained
   rate if you plan an internet-facing trap.
3. Configure [privacy settings](privacy.md) before the first sensor goes live:
   `internal_cidrs` (office, VPN, CI networks), the employee retention class, and
   `pseudonymize: read` if analysts other than the owner use the console.
4. Add known actors for internal scanners and authorized testers
   ([precision](precision.md)).
5. Publish the employee notice (below) before decoys go live on internal networks.
6. Plant decoys, enroll sensors, send a test alert.

## 3. Success criteria

| Criterion | Target |
| --- | --- |
| Alerts that were real (true positive or authorized test) | > 90% |
| Time from decoy use to alert | < 1 minute |
| Detections not seen by existing tools | at least one, or a documented "nothing touched it" |
| Operating effort | < 1 hour per week |
| Privacy incidents (complaints, out-of-policy access to employee data) | 0 |

## Privacy and legal basis

> Not legal advice. This section is a starting point to discuss with your DPO and legal
> counsel. It reflects common readings of LGPD (Lei 13.709/2018) and GDPR (Regulation
> (EU) 2016/679); your obligations depend on your jurisdiction, sector, works council or
> union agreements and internal policies.

### Legal basis

| | LGPD | GDPR |
| --- | --- | --- |
| Basis | Art. 7 IX, legitimate interest of the controller (security of its systems), observing art. 10 (balancing, strictly necessary data, transparency) | Art. 6(1)(f), legitimate interest; recital 49 names network and information security as a legitimate interest |
| Security duty supporting it | Art. 46 (technical and administrative security measures) | Art. 32 (security of processing) |
| Employees | Art. 10 requires the processing to be necessary and expected; inform staff (art. 9) | Art. 88 and national employment law; inform staff (art. 13); consult the works council where required |
| Impact assessment | Art. 38: the ANPD may require a data protection impact report (RIPD); prepare one for legitimate-interest processing (art. 10 §3) | Art. 35: a DPIA is advisable (systematic monitoring of employees is a listed trigger in many supervisory authority lists) |
| Records | Art. 37 (record of processing operations) | Art. 30 (record of processing activities) |
| Data subject rights | Art. 18 (access, deletion, anonymization...); art. 16 allows keeping data for legal proceedings | Art. 15-22; art. 17(3)(e) exemption for legal claims; art. 21 right to object (compelling legitimate grounds) |

Why legitimate interest fits: decoys have no business use, so whoever touches one is,
almost by definition, looking where they should not. Decoy collects only what that
interaction reveals, keeps employee data for a short time, can pseudonymize it, and
does not monitor normal work. Consent is not a suitable basis for employees (imbalance of
power) and is impossible for attackers.

### DPIA / RIPD checklist

- [ ] Purpose stated: detect intrusions and misuse by humans, scripts and AI agents via
      decoys; no productivity or behavior monitoring.
- [ ] Necessity: decoys placed only where legitimate users have no reason to go; no
      decoy in personal spaces (personal mailboxes, HR files).
- [ ] Data inventory: the table in [privacy](privacy.md#what-personal-data-decoy-processes).
- [ ] `internal_cidrs` lists every internal network, VPN pool and CI runner range.
- [ ] Employee retention class enabled (it is off by default; recommended 30 days
      events, 90 days sessions and alerts) and documented in the retention table below.
- [ ] Pseudonymization mode chosen (`read` or `ingest`) and who may see real values
      (admins and owners) documented.
- [ ] Access: roles assigned on least privilege; SSO enabled; audit log reviewed monthly.
- [ ] Data subject procedure: who runs the erasure API, response time, legal hold
      criteria.
- [ ] Transfers: everything self-hosted; list integrations that send alerts outside
      (SaaS SIEM, chat) and their safeguards. Optional LLM narratives off, or on a
      local model.
- [ ] Security of Decoy itself: encryption key and backups protected, backups expire
      in line with retention.
- [ ] Balancing test documented (interest, necessity, impact on employees, safeguards).
- [ ] Employee notice published; works council or union consulted where required.
- [ ] Review date set (end of pilot, then yearly).

### Retention table

Fill in with your settings. Values shown are the recommended ones; out of the box Decoy
keeps everything until you set them (Settings > Privacy).

| Data | Class | Retention | Setting |
| --- | --- | --- | --- |
| Raw events | all | install-wide: `DECOY__EVENT_RETENTION_DAYS` (Starter profile: 90 days) | env / Helm |
| Events | employee telemetry | 30 days | `employee.events_days` |
| Sessions | employee telemetry | 90 days | `employee.sessions_days` |
| Alerts | employee telemetry | 90 days (open or acknowledged alerts are kept until closed) | `employee.alerts_days` |
| Events, sessions, alerts | standard (attackers, unknown) | keep, or your incident evidence policy | `standard.*` |
| IOCs | all | per-type validity, then expired (see [IOCs](iocs.md)) | — |
| Audit log | — | keep | — |
| Backups | — | 14 days (Starter profile) | `backup.retentionDays` |

### Employee notice template

> **Security decoys on our network**
>
> To detect intrusions and misuse of our systems, [Organization] places decoys:
> fake credentials, documents, services and tools that have no business use. Nobody
> needs to open or use them to do their work.
>
> When anyone interacts with a decoy, we record what that interaction reveals: the
> network address and device information of the connection, the time, and what was
> requested or typed into the decoy (for example a username). We do not use decoys to
> monitor productivity or normal work, and we do not record anything outside the decoy.
>
> **Legal basis:** our legitimate interest in protecting our systems and data
> (LGPD art. 7 IX / GDPR art. 6(1)(f)).
> **Retention:** records about our own staff and systems are deleted after [30/90] days
> unless they are part of an open security investigation or a legal hold.
> **Access:** only the security team; analysts see pseudonymized addresses and
> usernames [if `pseudonymize` is on].
> **Your rights:** you can ask for access to or deletion of records about you, or object
> to the processing, by contacting [privacy contact]. We may keep records that are needed
> for an ongoing investigation or legal proceedings.
> **Questions:** [security contact], [DPO / encarregado contact].

## 4. Wrap-up

At the end of the pilot: export the alerts and IOCs you want to keep, review the audit
log, decide on the production profile, and either keep the workspace (adjusting
retention) or erase the pilot data and delete the workspace.
