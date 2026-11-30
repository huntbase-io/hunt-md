---
type: investigation
name: SSH brute-force infrastructure from your MISP
labels:
  - hunt
  - attack.t1110.001    # brute force: password guessing
  - attack.t1110.003    # brute force: password spraying
  - attack.t1078.003    # valid accounts: local accounts
  - attack.t1496        # resource hijacking (the cryptominer that follows)
tlp: green            # generic logic; the indicator list is pulled from your own MISP at run time
severity: high
created: 2026-11-29
hypothesis: >
  Infrastructure that our MISP community has recently tagged as SSH
  brute-force or TeamTNT-linked has reached our internet-facing Linux hosts,
  and at least one attempt ended in a successful login rather than a string of
  failures.
rationale: >
  Brute-force sources churn weekly, so a list pasted into the query is stale
  before the hunt is reviewed. Pulling the list from MISP at run time keeps it
  current and records which events each address came from. Failed attempts are
  background noise on any exposed sshd; the question that matters is whether a
  listed address ever got in.
analysis: >
  Pull recent to_ids IP attributes tagged for brute force or TeamTNT from MISP
  as a typed list, sweep sshd authentication logs for those addresses, and
  split the hits into "attempts only" and "logged in". A login from a listed
  address is triaged by an agent against the account, the host and what
  happened next. What falsifies the hypothesis is a complete sweep with no
  successful login from any listed address.
hunt:                   # why this hunt exists and what happens after (SPEC §3.3)
  trigger: ioc-sweep
  methodology: structured-hypothesis-driven
  applicability: universal
  handoff: keep-as-periodic-hunt
  justification: >
    TeamTNT-style operators turn one guessed SSH password into a cryptominer
    and a worm that scans onward from our address space. A successful login
    from known brute-force infrastructure is the moment that is still cheap to
    stop; the community has already done the attribution, so not using it is
    the expensive option.
  assets: [internet-facing Linux hosts, cloud workloads with sshd exposed]
scenario:               # the chain this hunt was written from (SPEC §3.4)
  summary: >
    Mass SSH scanning → password guessing or spraying against exposed sshd →
    a successful login with a weak or default credential → miner and
    propagation tooling dropped on the host.
  stages:
    - slug: ssh-brute-force
      name: Repeated failed SSH logins from listed infrastructure
      tactic: credential-access
      techniques: [T1110.001, T1110.003]
      observables: ["sshd 'Failed password' / 'Invalid user' from a listed address"]
    - slug: successful-login
      name: A listed address authenticates
      tactic: initial-access
      techniques: [T1078.003]
      observables: ["sshd 'Accepted password' or 'Accepted publickey' from a listed address"]
    - slug: post-login-payload
      name: Miner and propagation tooling dropped after login
      tactic: impact
      techniques: [T1496, T1105]
coverage:
  - stage: ssh-brute-force
    status: covered
    steps: [pull-brute-force-ips, sweep-ssh-auth]
  - stage: successful-login
    status: covered
    steps: [sweep-ssh-auth, triage-logins]
  - stage: post-login-payload
    status: not_visible
    reason: >
      sshd logs end at the login. What ran afterwards needs process telemetry
      from the host, which this hunt does not assume is collected.
    blind_spot: no-host-process-telemetry
blind_spots:            # what each dead end costs (SPEC §3.5)
  - id: no-host-process-telemetry
    stage: post-login-payload
    requires: "process execution telemetry (EDR, auditd or osquery) from the internet-facing Linux hosts"
    question: "whether a login from listed infrastructure was followed by a miner, a scanner or a new persistence mechanism"
    risk: >
      Without it a successful login can only be escalated, never cleared: the
      hunt cannot tell an admin on a shared VPN exit from an operator who
      dropped a miner and moved on.
    owner: linux-platform
references:
  - name: MispQL — SQL-like queries for MISP (MISP project)
    url: https://github.com/MISP/MispQL
  - name: MITRE ATT&CK G0139 — TeamTNT
    url: https://attack.mitre.org/groups/G0139/
  - name: "MITRE ATT&CK T1110.001 — Brute Force: Password Guessing"
    url: https://attack.mitre.org/techniques/T1110/001/
  - name: "MITRE ATT&CK T1110.003 — Brute Force: Password Spraying"
    url: https://attack.mitre.org/techniques/T1110/003/
  - name: "MITRE ATT&CK T1078.003 — Valid Accounts: Local Accounts"
    url: https://attack.mitre.org/techniques/T1078/003/
  - name: MITRE ATT&CK T1496 — Resource Hijacking
    url: https://attack.mitre.org/techniques/T1496/
parameters:
  lookback:     { type: duration, default: "14d", description: "how far back to sweep the authentication logs" }
  intel_window: { type: duration, default: "30d", description: "how recent a MISP attribute must be to count" }
  brute_force_ips:              # SPEC §3.7: a typed list that a query step fills at run time
    type: list[ip]
    description: >
      Addresses tagged for SSH brute force or TeamTNT. pull-brute-force-ips
      refreshes it on every run; the default is the last snapshot, used only
      when MISP cannot be reached.
    default: ["203.0.113.17", "198.51.100.42", "192.0.2.201"]   # documentation addresses stand in for the snapshot
    from:
      kind: misp-event
      step: pull-brute-force-ips   # the query that fills this list (out=$brute_force_ips)
      ref: ["1432", "1517"]        # the MISP events the snapshot's members came from
      observed: 2026-11-29
targets:
  # MISP is an intelligence source: it says what is known about adversaries,
  # not what happened on our estate, so it resolves to no telemetry plane (SPEC §6).
  misp:   { category: intel,    name: MISP, huntbase: { product: misp-feed } }
  siem:   { category: siem,     name: SIEM, telemetry: [endpoint], huntbase: { product: azure_log_analytics } }
  edr:    { category: endpoint, name: EDR }
  hunter: { agent: true,        name: Hunt agent }
  tier2:  { role: analyst,      name: Tier-2 analyst }
---

# SSH brute-force infrastructure from your MISP

Turns what your MISP community already knows about SSH brute-force
infrastructure into a hunt over your own authentication logs. A MispQL query
pulls the current list of tagged addresses, with the events they came from; a
SIEM query sweeps sshd logs for them; only a successful login goes on to
triage, and containment is gated behind approval.

## pull-brute-force-ips
```mispql target=misp params=(window=intel_window) out=$brute_force_ips provenance=event_id role=scoping
~~~yaml
source: attributes
reads: [value, event_id, type, Tag, to_ids, timestamp]
expected: >
  One row per IP attribute, first column the address and second the MISP event
  it belongs to. Tens to a few hundred rows is normal for a 30-day window.
~~~
SELECT value, event_id
FROM attributes
WHERE type IN ('ip-src', 'ip-dst')
  AND tags IN ('misp-galaxy:threat-actor="TeamTNT"', 'circl:incident-classification="brute-force"')
  AND to_ids = TRUE
  AND timestamp >= '{{window}}'
```

## sweep-ssh-auth
```kql target=siem params=(days=lookback, ips=$brute_force_ips) role=detection-candidate
~~~yaml
source: Syslog
reads: [TimeGenerated, Facility, ProcessName, SyslogMessage, Computer]
expected: >
  Failed attempts from some listed addresses are likely on any exposed host.
  A row with successes > 0 is the signal.
silence: not_evidence_of_absence   # hosts that do not forward auth logs are not swept
~~~
Syslog
| where TimeGenerated > ago({{days}})
| where Facility in ("auth", "authpriv") and ProcessName == "sshd"
| extend SrcIP = extract(@"from ((?:\d{1,3}\.){3}\d{1,3})", 1, SyslogMessage)
| where SrcIP in (split("{{ips}}", ","))
| extend Outcome = case(SyslogMessage startswith "Accepted", "success",
                        SyslogMessage has_any ("Failed password", "Invalid user", "authentication failure"), "failure",
                        "other"),
         User = extract(@"for (?:invalid user )?(\S+) from", 1, SyslogMessage)
| summarize failures = countif(Outcome == "failure"), successes = countif(Outcome == "success"),
            users = make_set(User, 20), first_seen = min(TimeGenerated), last_seen = max(TimeGenerated)
    by SrcIP, Computer
```

## any-successful-logins
if: `sweep-ssh-auth.successes > 0`
then: → triage-logins
else: → review-attempts

## triage-logins
```agent target=hunter
objective: >
  For each host where a listed address logged in, work out whether this is an
  operator or a legitimate user who happens to share the address (a VPN exit,
  a cloud NAT, a scanner we run ourselves). Use the account, the key or
  password method, the time against the failure burst, and the MISP events the
  address came from. Flag each login as likely-operator, likely-benign or
  unknown, with the evidence.
context: [sweep-ssh-auth, pull-brute-force-ips]
tools: [siem, misp]
success_criteria: >
  Every successful login is rated, each rating cites the sweep row and the MISP
  event id behind the address.
max_iterations: 6
```

## operator-got-in
if~: "at least one successful login from listed infrastructure is more likely an operator than a legitimate user sharing the address" (confidence: high, judge=hunter)
then: → contain
indeterminate: → manual-review
unavailable: → manual-review (blind_spot: no-host-process-telemetry)   # escalate, never close
else: → close-with-notes

## contain
```action target=edr
~~~yaml
approval: required
track: containment
~~~
For each host with a likely-operator login: isolate the host, lock the account
that was used, and rotate its credentials and authorised keys.
```
→ manual-review

## manual-review
```manual target=tier2
Review each flagged login with the host owner. Check what ran after the login
(shell history, new cron entries, new users, unexpected outbound connections)
and record whether the host needs rebuilding. Report any address that turned
out to be shared infrastructure back to the MISP event as a false positive.
```
→ end

## review-attempts
```manual target=tier2
No listed address logged in during the window. Record which hosts saw
attempts and how many, so exposure can be reviewed with the owners, and note
any host that was expected in the sweep but sent no auth logs.
```
→ end

## close-with-notes
```manual target=tier2
Record why each login was judged legitimate, and add a sighting or a false
positive note to the MISP event so the next run, here or at a peer, starts
from better intelligence.
```
→ end
