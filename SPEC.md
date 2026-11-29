# hunt.md — specification

**Version:** 0.7 (draft) · **Status:** Working proposal · **Changes:** see `CHANGELOG.md`
**License of this document:** see `LICENSE`

`hunt.md` is an **open, portable, human-first Markdown format for threat-hunting
playbooks**. A `.md` file describes a hunt as a typed graph of steps — queries,
data collection, agent reasoning, decisions, human tasks, and actions — that a
compliant runtime can render, review, and (if it supports execution) run.

The format is **vendor-neutral**. It defines its own small object model (the
IR). Runtimes and interchange targets are reached through **adapters** — see
`PROFILES.md` for the Huntbase runtime, CACAO v2 export, and a minimal
docs-only profile. No single platform's capabilities constrain the format;
instead, each runtime declares a **capability profile**, and a linter checks a
hunt against the profile it's targeting.

---

## 1. Design principles

1. **Portable first.** The format is not tied to any product. Query languages,
   agents, and data sources are open — a hunt authored for one stack renders
   and diffs anywhere, and runs anywhere that has the connectors.
2. **Human-readable, git-native.** Plain Markdown + YAML frontmatter. Reviewable
   in a PR, renderable in any viewer, editable without tooling.
3. **Deterministic *and* agentic are first-class.** "Run this exact query on this
   source" and "an agent should investigate X" are both native constructs —
   because real hunts are hybrid.
4. **Agent-neutral.** A step may delegate to *an* agent. The format never names a
   specific agent/vendor/model in its core; the runtime binds which agent runs.
5. **Capability profiles, not lowest-common-denominator.** The format stays
   expressive (runtime dataflow, branching, loops, sub-playbooks). Each runtime
   publishes what it supports; the linter reports what a given hunt needs.
6. **Lossless round-trip.** `md → IR → md` is stable; `IR → md → IR` is
   semantically equal. Nothing is silently dropped (§2).

---

## 2. Fidelity model (round-trip contract)

| Tier | Syntax | Coverage |
|---|---|---|
| 1 **Native** | dedicated markdown | the ~90% of constructs hunts use (§4–§9) |
| 2 **Annotated** | `~~~yaml` blocks on any element | any object property without dedicated syntax (timeouts, owner, references, platform hints…) |
| 3 **Raw** | fenced ` ```hunt-json ` blocks | anything else — preserved verbatim |

A decompiler MUST emit Tier‑1 where possible, spill unknown properties into
Tier‑2, fall back to Tier‑3, and never drop data.

---

## 3. Document structure

```
YAML frontmatter   → playbook metadata + parameters + targets
# Title            → playbook name
prose              → description / hypothesis
## step-name       → one step per section, in document order
### sub-step       → optional inline grouping (§7.1)
```

### 3.1 Frontmatter

```yaml
---
# id/version are written back by a compiler on first run (§10).
type: investigation                 # playbook_type (free string; "investigation" typical)
name: Kerberoasting hunt            # optional; falls back to the H1
labels:                             # attack.tXXXX[.YYY] → ATT&CK techniques; others → tags
  - hunt
  - attack.t1558.003
severity: high                      # critical | high | medium | low  (or 0–100; §3.2)
tlp: amber
hypothesis: >
  Service accounts are being kerberoasted from non-admin workstations.
rationale: >                        # why this hypothesis, why this scope (optional)
  Sector reporting shows RC4 roasting preceding ransomware; our SPN estate is unaudited.
analysis: >                         # the analytic approach: pivots, baselines, what falsifies it
  Stack 4769/0x17 by account and source; a burst from many workstations refutes "backup job".
hunt:                               # why the hunt exists, what happens after (§3.3)
  trigger: intel-report
  handoff: keep-as-periodic-hunt
  justification: >
    A cracked SPN password is reusable until rotated and invisible to MFA.
references:
  - name: CISA AA23-320A
    url: https://www.cisa.gov/...
parameters:                         # launch-time inputs; portable {{name}} placeholders
  lookback:  { type: duration, default: "14d" }
  suspects:  { type: string }       # no default → collected at launch or bound at runtime
targets:                            # abstract data sources / agents / people (§6)
  siem:   { category: siem,      name: SIEM, telemetry: [identity] }
  edr:    { category: endpoint,  name: EDR }
  hunter: { agent: true,         name: Hunt agent }     # generic agent — runtime binds it
  tier2:  { role: analyst,       name: Tier-2 analyst }
provenance:                         # who, and where from (§3.6)
  authors: [{ name: Hunt team, org: Example ISAC }]
---
```

`rationale` and `analysis` are prose beside the hypothesis: *why this
hypothesis and scope* and *how it is tested* — the pivots, the baselines, what
would falsify it. Reviewers want them in a PR; sharing profiles carry them on
the hypothesis object instead of synthesising a summary from the steps.

Unknown frontmatter keys pass through (Tier 2) — the parser keeps them and
every exporter carries them verbatim (`x_hunt_frontmatter` in a definition,
`x-hunt.frontmatter` in CACAO). `parameters`, `targets`, `labels`, `severity`,
`hypothesis`, `hunt` have defined meaning (§11). A profile MAY define a
namespaced block for facts only it needs (e.g. `huntbase:` bindings on targets,
`misp:` for MISP-only knobs); such blocks are documented in PROFILES.md, never
here, and every other profile ignores them.

### 3.3 The `hunt:` block — why this hunt exists

A hunt is a hypothesis plus a programme decision: someone chose to spend
analyst time on it, and something happens when it ends. That decision is a fact
about the hunt, not about any sharing platform, so it has a neutral home. All
keys are optional; the vocabularies are the HUNT-EX ones (they are the PEAK /
TaHiTI vocabulary), so a hunt classifies for sharing without a profile-specific
block.

```yaml
hunt:
  trigger: crown-jewel          # intel-report | sector-alert | prior-hunt | incident-followup | red-team |
                                # purple-team | crown-jewel | detection-gap | analyst-intuition | ioc-sweep
  methodology: structured-hypothesis-driven   # | unstructured-baseline | model-assisted  (default: the first)
  applicability: universal      # universal | sector-specific | environment-specific | campaign-specific
  handoff: promote-to-detection # promote-to-detection | keep-as-periodic-hunt | retire | escalated-to-ir |
                                # handed-to-detection-engineering
  justification: >              # prose: the obligation, exposure or asset that pays for this hunt
    Cardholder-data systems are in PCI scope; certificate-based escalation
    bypasses every password control we report on.
  assets: [cardholder-db, issuing CAs]   # business assets or processes at stake
  review_by: 2027-03-01         # justifications go stale; when to re-examine this one
```

`trigger` is the structured half of the business justification — the *kind* of
reason the hunt exists. `justification` is the prose half: what makes a negative
result defensible rather than wasted spend. A library index filters on the
first; a report quotes the second. Linters warn on an off-vocabulary value and
never reject; a missing `justification` is a `quality`-profile warning (§13).

### 3.4 Scenario and coverage — which stages this hunt can see

A hunt written from an intrusion report covers some stages of that intrusion
and not others, and a reader cannot tell from the steps alone whether a missing
stage was judged out of scope, could not be observed, or was forgotten. The
`scenario:` block states the chain; `coverage:` says, per stage, what this hunt
does about it. Both are optional; together they render as a table.

```yaml
scenario:
  summary: MAQ abuse → ESC1 enrolment → PKINIT as a tier-0 identity → lateral movement
  stages:
    - slug: machine-account-creation
      name: Attacker creates a computer account under the default quota
      tactic: persistence                 # ATT&CK tactic short name; shape-checked only
      techniques: [T1136.002]
      observables: ["4741 from a non-delegated creator"]
    - slug: esc1-enrolment
      techniques: [T1649]
    - slug: lateral-movement
      techniques: [T1021]
coverage:
  - stage: machine-account-creation
    status: covered              # covered | not_visible | out_of_scope | existing_rule
    steps: [query-machine-account-creation]
  - stage: esc1-enrolment
    status: covered
    steps: [collect-ca-database, analyze-ca-requests]
  - stage: lateral-movement
    status: not_visible
    reason: "No lateral-movement telemetry in scope; needs 4624/4648 with logon type."
    blind_spot: no-lateral-telemetry     # optional link to a §3.5 record
```

| status | meaning |
|---|---|
| `covered` | one or more named steps examine this stage; `steps:` is required and must resolve |
| `not_visible` | the hunt cannot examine it — a telemetry or process gap; `reason:` expected, and a `blind_spot:` link is how it becomes a request (§3.5) |
| `out_of_scope` | deliberately left to another hunt or control; `reason:` expected (link the other hunt in `related:` when it exists) |
| `existing_rule` | a detection already covers it; the hunt does not repeat it |

Lint: when either block is present, every stage slug appears in `coverage`
(error); `covered` names real step slugs (error); `not_visible` /
`out_of_scope` without a `reason` warns; an off-vocabulary status warns. The
`quality` profile (§13) warns when fewer than two stages are covered — a
one-stage hunt is a rule.

### 3.5 Blind spots — what a dead end costs

Hunts routinely stop not because the hypothesis was refuted but because the
data or the process needed to answer it does not exist: a source is not
onboarded, retention expired, a field is unparsed, nobody owns the template. The
format already keeps that state distinct (`unavailable:`, §7.2) and forbids
closing on it (§8.1). What it did not record is *what the gap costs*, which is
the most valuable output a failed hunt produces and the thing that evaporates
if it only lives in an analyst's head.

A `blind_spots:` entry is that record, written once and referenced from
wherever the dead end occurs:

```yaml
blind_spots:
  - id: no-ca-audit-events
    stage: esc1-enrolment                  # optional; a §3.4 stage slug
    requires: "ADCS role-service auditing (4886–4888) on every issuing CA"
    question: "which host each certificate request came from"
    risk: >
      Without the source host, an issued certificate cannot be tied to a
      workstation, so containment scopes to the identity only and the actor's
      foothold survives.
    owner: pki-platform
    remediation: "enable Audit Certification Services + CA AuditFilter 127"
```

| key | meaning |
|---|---|
| `id` | required, unique; what the references below name |
| `requires` | the source, field, retention or process that is missing |
| `question` | what could not be answered without it |
| `risk` | the business exposure of leaving it that way — prose, at whatever fidelity the author can manage |
| `stage`, `owner`, `remediation` | optional: where in the chain, who fixes it, how |

Three things point at a blind spot:

- a `coverage:` entry with `status: not_visible` (`blind_spot: <id>`, §3.4);
- an `unavailable:` branch — `unavailable: → escalate-gap (blind_spot: <id>)` — so
  the decision that could not be made names its cost;
- a run result's `telemetry_coverage.missing[].blind_spot` (§12), so the gap the
  runtime actually hit is the one the author anticipated.

Aggregated across a library, blind spots are the demand signal for the next
data source. Lint: ids unique (error); a reference to an undeclared id (error);
an entry with no `requires` or `risk` warns; the `quality` profile warns on an
`unavailable:` branch that names no blind spot.

### 3.6 Provenance — who wrote it, where it came from, whether a machine drafted it

```yaml
provenance:
  authors:                        # people or teams; a string or {name, org, contact}
    - { name: ISAC hunt team, org: Example ISAC }
  source:                         # when the hunt was imported or adapted
    system: misp                  # misp | cacao | huntbase | url | other
    ref: 2930ccb3-…               # event uuid / playbook id / URL
    imported: 2026-08-18
  generated:                      # when a tool drafted it
    by: hunt-pipeline
    model: <model id>
    from: https://…               # the report it was generated from
    gates: [dry-run, lint, critic, human-review]   # checks it passed
```

All optional. A public library can say which hunts were machine-drafted and
what they passed; an importer records where a peer's hunt came from instead of
stashing an id in a profile block. Profiles map `authors` to their own
contributor field (MISP `contributor`, CACAO `created_by`) and carry the rest
in their extension. Lint: shape and vocabulary warnings only.

### 3.2 Severity
Prefer the ordinal words `critical | high | medium | low`. A numeric `severity`
(0–100, CACAO-style) is accepted; runtimes that are ordinal bucket it
(`≥80 critical, ≥50 high, ≥20 medium, else low`).

---

### 3.7 Typed parameters and indicator provenance

A `parameters:` entry declares a launch-time input (§5.2). Its `type` is what a
runtime uses to collect and validate the value:

- **scalars** — `string`, `number`, `integer`, `boolean`, `duration`, `date`,
  `host`/`hostname`, `ip`/`ipv4`/`ipv6`, `domain`, `url`/`uri`, `hash`, `email`,
  `path`, `user`, `query`;
- **typed lists** — `list[<member>]` where the member is one of `domain`, `ip`,
  `ipv4`, `ipv6`, `hash`, `url`, `host`/`hostname`, `email`, `path`, `user`,
  `string`.

Indicator lists rot. A hunt that embeds them in the query text becomes a rule;
one that parameterises them loses track of where they came from. An optional
`from:` records that, so a runtime can refresh the list and a reader can see its
age:

```yaml
parameters:
  c2_domains:
    type: list[domain]
    default: ["tunnel.example.us.ngrok.example", "cdn.example.invalid"]
    from:
      kind: article        # stix-collection | misp-event | feed | article | advisory | incident | manual
      ref: https://…       # collection id, event uuid, feed name or URL
      observed: 2026-05-11
```

**Substitution.** A list parameter substitutes as its members joined by `,`, so
a query written against the portable placeholder keeps working
(`where name in~ (split("{{c2_domains}}", ","))`). A runtime MAY offer a native
list binding as well; the comma form is the contract every profile supports.

**Lists filled by a query step.** A volatile list is often itself the answer
to a query against an intelligence source (§6): "IP addresses tagged for this
campaign in the last 30 days". It stays a parameter, so it is typed, carries
provenance and has a value a runtime without dataflow can launch with. A query
step fills it at run time by writing `out=$<name>` with the parameter's name,
and `from.step` names that step:

````markdown
parameters:
  brute_force_ips:
    type: list[ip]
    default: ["203.0.113.17", "198.51.100.42"]   # the last snapshot
    from:
      kind: misp-event
      step: pull-brute-force-ips   # the step that refreshes the list
      ref: ["1432", "1517"]        # the events the snapshot came from
      observed: 2026-11-29

## pull-brute-force-ips
```mispql target=misp out=$brute_force_ips provenance=event_id
SELECT value, event_id FROM attributes
WHERE type IN ('ip-src', 'ip-dst') AND tags = 'tlp:green' AND timestamp >= '7d'
```

## sweep-auth-logs
```kql target=siem params=(ips=$brute_force_ips)
Syslog | where extract(@"from (\S+)", 1, SyslogMessage) in (split("{{ips}}", ","))
```
````

- **Members** are the distinct, non-empty values of the step's first result
  column, checked against the member type. A value that fails the check is
  dropped and counted in the run, not passed through.
- **Provenance.** `provenance=<column>` names a result column whose distinct
  values identify where each member came from — for `misp-event`, the event
  ids or uuids (uuids when the hunt is shared beyond one instance, since ids
  are local to it). After a run, `from.ref` is that set and `from.observed` the
  run date; the step's `target=` says which source to refresh from.
- **Resolution.** A consumer binds the list as `$name` (preferred: the dataflow
  is visible) or as the parameter `name`; both mean the same value. It is the
  step's output when the step ran in this run, else the parameter's launch
  value (the snapshot, or what the launcher supplied). An empty result is an
  answer: the list is empty, and does not fall back to the snapshot.
- **Snapshot.** A runtime MAY write the refreshed list back as `default` with
  the new `from.ref` and `from.observed`, as a compiler writes back `id` and
  `version` (§10), so the document shows the age of the list it last ran with.

Lint: an unknown scalar type or list member warns (the value is kept); a
malformed `from:` warns; `from.step` that names no step, a step that is not a
query or collection, or a step with no `out=$<name>`, warns, as does
`from.step` on a scalar parameter. `from:` is *expected* on the member types that rot
between campaigns — `domain`, `ip`, `ipv4`, `ipv6`, `url`, `hash` — and a list
of those without it warns; a list of tool paths, hostnames or usernames ages far
more slowly and is not held to the same rule (recording `from:` on one is still
good practice). The `quality` profile (§13) warns when a volatile list's
`from.observed` is more than a year old.

### 3.8 Related hunts and series

A long intrusion chain is better hunted as two or three focused hunts than one
shallow one, and hunt.md is deliberately **one hypothesis per file**. That only
works if the files can point at each other.

```yaml
series:                        # this file's place in a deliberate sequence
  slug: adcs-escalation
  index: 2
  total: 3
  title: ADCS escalation, part 2 — enrolment and use
related:
  - { hunt: adcs-esc1-template-discovery, relation: precedes }
  - { hunt: adcs-esc8-relay, relation: sibling }
  - { hunt: https://example.org/hunts/old-adcs.md, relation: supersedes,
      reason: "Replaced by the CA-database approach; the old one relied on 4886 auditing." }
```

| relation | meaning |
|---|---|
| `precedes` / `follows` | ordered parts of one investigation |
| `sibling` | independent hypotheses about the same activity |
| `alternative` | a different way to test the same hypothesis |
| `supersedes` / `superseded-by` | one replaces the other |
| `out-of-scope-alternative` | a hypothesis this hunt deliberately does **not** test, and why |

`out-of-scope-alternative` is where a hypothesis the author *chose not to test*
lives — real analytic content that previously had nowhere to go. `reason:` is
expected on it, and on either `supersedes` direction.

`hunt:` is a slug in the same library, a path, or a URL. Lint: `index ≤ total`
(error); an off-vocabulary relation warns; a missing `reason` where one is
expected warns; a duplicate relation warns. When the linter is given the
library's slugs — the reference CLI passes the sibling `.md` files of the file
being linted — a bare slug that names nothing in it warns for the relations a
reader *navigates* (`precedes`, `follows`, `sibling`, either `supersedes`
direction) and is an info note for `alternative` and
`out-of-scope-alternative`, which may legitimately name a hunt nobody has
written yet.

Profiles: MISP export carries the series position and each relation as an
annotated event attribute, and the hypothesis object's local id follows
`series.index` (`H2` for part 2). On import, an event carrying several
`threat-hunt-hypothesis` objects becomes several files rather than one lossy
one: `huntmd convert event.json --split -o hunts/` writes one hunt per
hypothesis — each with only the queries that declare its `hypothesis-id` — wired
together with `series:` and `sibling` relations. Without `--split` the first
hypothesis is converted and the rest are declared under `related:`.

## 4. Steps and step kinds

Each `##` heading is one step; the heading text is its **slug** (stable
identity; the step id is derived from it, §10). The compiler infers the **kind**
from the section's content; an explicit override is a heading suffix
`## triage [agent]`.

| Section contains | Step kind | Meaning |
|---|---|---|
| a query block (§5) | `query` | run a query against a data source |
| a ` ```collect ` block (§5.4) | `collection` | run a data-collection primitive (pack/sweep) |
| an ` ```agent ` block (§8) | `agent` | delegate reasoning to an agent |
| an `if:` / `if~:` / `switch:` clause (§7) | `decision` | branch on a condition |
| a `while:` clause (§7.4) | `loop` | repeat until a condition holds |
| a ` ```manual ` block (§9) | `task` | a human task assigned to a role/person |
| a ` ```action ` block (§9) | `action` | a change/response (containment, remediation) |
| a `run:` clause (§7.5) | `subplaybook` | invoke another hunt.md |
| a `parallel:` / `join:` clause (§6) | *(graph only)* | concurrency — edges, not a step |

Runtimes that lack a kind reject it (or degrade) per their profile — they never
silently mis-run it.

### 4.1 Flow (edges)
Document order is the default sequence. An explicit jump overrides it:
`→ close-benign` (`->` accepted). Branches use `then:`/`else:`/`indeterminate:`
(§7). `→ end` marks a terminal step. Start/end steps are implicit (graph
roots/leaves).

### 4.2 Step attribute block (Tier 2)
```markdown
## disable-account
~~~yaml
timeout: 300000
approval: required           # gate this step behind human approval
in:  [suspects]              # explicit inputs (else inferred from body refs)
out: [disabled]             # named outputs (§8, §5.3)
~~~
```

---

## 5. Queries & collections

A fenced block whose info-string language is a query language is a `query` step.
The body is the query; the info-string carries routing + parameters.

````markdown
## enumerate-spn-requests
```kql target=siem params=(days=lookback)
SecurityEvent
| where TimeGenerated > ago({{days}})
| where EventID == 4769 and TicketEncryptionType == "0x17"
| summarize requests=count() by Account
```
````

### 5.1 Language tag — open, linted
`query_language` is an **open string**. A compiler MUST NOT reject unknown
languages; a linter SHOULD warn outside the known set below. Runtimes map the
tag to whatever transport they have (see profiles); an unmapped language is a
profile-level lint, not a format error.

The known set, and how each tag shares (its HUNT-EX `query-language` value —
the single table the reference linter and the MISP exporter both read):

| tag | HUNT-EX | note |
|---|---|---|
| `kql`, `kusto` | `kusto` | Microsoft Sentinel / Defender |
| `spl` | `spl` | Splunk |
| `esql` | `esql` | Elastic ES\|QL |
| `eql` | `eql` | Elastic Event Query Language |
| `esdsl` | `other` | Elasticsearch Query DSL — HUNT-EX has no peer (`kibana-query` is Kibana's KQL) |
| `aql` | `aql` | IBM QRadar |
| `xql` | `xql` | Palo Alto Cortex |
| `cql` | `cql` | CrowdStrike |
| `sql`, `mysql`, `sqlite`, `osquery` | `sql` | dialects share one value |
| `cypher`, `kestrel` | `other` | graph / hunting DSLs |
| `mispql` | `other` | MispQL (MISP project): SQL-like queries over a MISP instance — HUNT-EX has no value yet |
| `storm` | `other` | Storm (Vertex Synapse): queries over a threat-intelligence graph — HUNT-EX has no value yet |
| `sigma`, `yara`, `yara-l` | same name | portable detection formats |
| `stix` | `stix-pattern` | STIX 2 patterning |
| `suricata`, `snort` | `suricata-snort` | network rules |
| `shell`, `bash`, `powershell`, `python`, `pseudocode` | same name (`bash` → `shell`) | scripts and prose logic |

Anything else exports as `other`. Which tags a runtime *executes* is that
runtime's profile (PROFILES.md), not this table.

### 5.2 Info-string parameters
- `target=<slug>` — a frontmatter `targets:` entry (§6). Required for queries.
- `params=(qname=source, ...)` — bind a query placeholder to a **parameter** or
  a **variable** (`$var`, §5.3). In the body reference it as `{{qname}}` (the
  portable placeholder) or the language's native form. Keeping values out of the
  query text is injection-safe, cacheable, and gives the decompiler structure.
- Any other `key=value` passes through to the step (Tier 2).

### 5.3 Variables & dataflow (`out` / `in`)
A step MAY name outputs and consume prior outputs — this is how expressive
hunts pass data:

````markdown
```kql target=siem out=$spn_events
...
```

## triage
```agent target=hunter in=[$spn_events] out=$verdict
...
```
````

`$name` binds a runtime variable; `{{name}}` interpolates a launch-time
parameter. **Runtime support for `$var` dataflow varies** — a runtime that lacks
it (see the Huntbase profile) lints these steps and offers a documented fallback
(e.g. session/entity scoping). The format keeps dataflow first-class so it stays
expressive and CACAO/SOAR-portable.

A query step whose `out=$name` matches a declared `list[…]` parameter fills that
parameter (§3.7): its rows become a typed indicator list with provenance, so a
runtime without named binding still has a value to launch with.

### 5.4 Collections
` ```collect ` is a `collection` step (a named data-collection primitive rather
than an ad-hoc query): body is `pack: <name>` or a tool-native spec, with the
same `target=`/`params=` info-string.

### 5.5 Verification contract — what a query reads, whether it has run

A query block says which language it is in and which target it binds to, but
not what it *reads*, so a runtime cannot preflight it and a reader cannot tell
whether it has ever run. Four optional Tier-2 attributes close that gap:

````markdown
## rare-node-launches
```kql target=edr params=(days=lookback)
~~~yaml
source: DeviceProcessEvents            # surface, table or index the query reads
reads: [DeviceName, FolderPath, InitiatingProcessFileName, Timestamp]
verified: dry-run                      # none | dry-run | executed
verified_at: 2026-09-07
~~~
DeviceProcessEvents | where …
```
````

`reads` lets a runtime check column availability before launch and lets a
coverage report say, per column, what is missing. `verified` lets a library
filter out never-run content; it is a claim about *this revision* of the query
— the linter cannot know whether the query changed since `verified_at`, so
drift is the author's to manage (the `quality` profile warns past a
configurable age). Lint: off-vocabulary `verified` warns; `verified: none` on a
`tlp: clear` hunt warns (public content should have been run somewhere);
`verified_at` without `verified` warns.

The Huntbase definition carries these as named `primitive_config` keys
(`source`, `reads`, `verified`, `verified_at`) so the runtime can act on them;
other profiles carry them as Tier-2 attributes.

### 5.6 Expected signal and silence — what an empty result does not prove

§7.2 separates "examined, undecided" from "could not examine" at decision
level. A query step has no place to say what a hit looks like and what an empty
result proves, and that is where most silent-benign mistakes are made. Two
optional Tier-2 attributes:

````markdown
```kql target=siem
~~~yaml
expected: >
  One or more 4886/4887 events whose Attributes carry a SAN naming a principal
  other than the requester. Zero rows is the common case.
silence: not_evidence_of_absence     # default | evidence_of_absence
~~~
…
```
````

| value | meaning |
|---|---|
| `not_evidence_of_absence` | (default) the source may be incomplete for the window — off by default, retention rolled, partially onboarded — so zero rows says nothing about the behaviour |
| `evidence_of_absence` | the source is complete for the window; zero rows means the behaviour did not occur where this source would see it |

Lint: a decision whose `else:` reaches `end` (explicitly or by omission), and
whose upstream query steps *all* declare `silence: not_evidence_of_absence`,
warns — the hunt is closing on silence its own author said proves nothing.
Route the `else:` to a review or collection step, or examine a source whose
silence is evidence. The rule fires only when `silence:` was written; a hunt
that says nothing is linted exactly as before.

---

### 5.7 Prevalence and baseline — the stack-count-and-compare move

The single most common hunting move — count a value across the fleet, flag the
rare ones, compare to a prior window — has had no representation: it is written
as an arbitrary `GROUP BY` and the runtime cannot help. Two optional Tier-2
attributes declare the intent:

````markdown
```kql target=edr params=(days=lookback)
~~~yaml
prevalence:
  key: [FolderPath, FileName]         # what is being counted
  by: DeviceName                      # the distinct-count dimension
  rare_below: 3                       # flag values seen on fewer than N hosts
baseline:
  window: "{{days}}"                  # the period the comparison spans
  compare: prior_equal_window         # prior_equal_window | first_seen | new_this_window
~~~
DeviceProcessEvents | summarize hosts=dcount(DeviceName) by FolderPath, FileName
```
````

| `baseline.compare` | meaning |
|---|---|
| `prior_equal_window` | the same key over the preceding window of equal length; what is new or grew |
| `first_seen` | the key's earliest occurrence in the source; what appeared during the window |
| `new_this_window` | keys absent from all earlier data; a stricter first-seen |

A runtime that can compute first-seen or a prior-window comparison natively does
so from the declaration; one that cannot runs the query as written — the query
is still the ground truth. The Huntbase definition carries both as named
`primitive_config` keys. Lint: shape only (warn). The `quality` profile (§13)
warns when no query step declares `prevalence` or contains an aggregation — a
hunt that never asks "how common is this?" is a rule.

### 5.8 Query role and the paired portable form

A hunt with several queries does not say which one *is* the detection. An
optional `role=` in the info string does:

| role | meaning |
|---|---|
| `scoping` | narrows the estate to where the hypothesis could hold |
| `baseline` | establishes what normal looks like (usually with `prevalence`, §5.7) |
| `enrichment` | adds context to candidates found elsewhere |
| `triage` | separates candidates for a human or agent decision |
| `detection-candidate` | the query worth promoting to a standing rule |

A query that is worth promoting is usually worth *sharing*, and the native
dialect is the part a peer cannot use. So a query step may carry a second fence
flagged `portable`: the native block is what runs, the portable block is what
travels.

````markdown
## kdc-weak-cert-mapping
```kql target=siem role=detection-candidate
Event | where Source == "Microsoft-Windows-Kerberos-Key-Distribution-Center" | where EventID in (39, 41)
```
```sigma portable
title: Weak certificate mapping observed by the KDC
logsource: { product: windows, service: system }
detection:
  kdc: { Provider_Name: 'Microsoft-Windows-Kerberos-Key-Distribution-Center', EventID: [39, 41] }
  condition: kdc
level: high
```
````

The `portable` flag is what makes the second fence a twin rather than a
redefinition — without it, a later fence still replaces the step's query, as it
always did, so no existing document changes meaning. Portable languages:
`sigma`, `yara`, `yara-l`, `stix`, `suricata`, `snort`.

Lint: an off-vocabulary `role` warns; a portable block in a non-portable
language, or an empty one, warns. `hunt.handoff: promote-to-detection` (§3.3)
with no `detection-candidate` query is an info note by default and a warning
under the `quality` profile — the hunt has promised a promotion without saying
what gets promoted, but `handoff` predates `role`, so an existing hunt is
notified rather than newly warned. A portable block on a step that is not the
detection candidate is likewise a note.

Profiles: the definition and CACAO carry the twin verbatim
(`primitive_config.portable`, `x_hunt_portable`). MISP emits it as its own
standard `sigma`/`yara` object, linked `tests` → the hypothesis and
`derived-from` → the `threat-hunt-query` — which is what upstream guidance asks
for when detection logic is portable. On import, a `sigma`/`yara` object that
names the query it came from is restored as that step's twin rather than a
separate step.

## 6. Targets (data sources, agents, people)

Declared once in frontmatter `targets:` and referenced by slug. A target is
**abstract** — it names a *kind* of source, not a specific connection:

- Data source: `{ category: siem | endpoint | iam | cloud | network | identity | ... , name }`.
- Agent: `{ agent: true, name, model?: <hint> }` — a reasoning agent; the runtime
  binds which one. `model` is an optional non-binding hint.
- Person/role: `{ role: <role>, name }` or `{ individual: <name> }`.
- Intelligence source: `{ category: intel, name }` — what is known about
  adversaries (events, indicators, galaxies), not telemetry about the estate:
  a MISP instance, a threat-intelligence graph, a feed store. Queries against
  it usually fill an indicator list (§3.7) or enrich candidates. It resolves to
  no telemetry plane by design.

**Platform binding is optional and namespaced** — a hunt may pin a target to a
specific product for a given runtime without losing portability:

```yaml
targets:
  siem: { category: siem, name: MS Sentinel, huntbase: { product: azure_log_analytics } }
```

A runtime uses its own namespace hint if present, else resolves the abstract
`category` to an available connector, else lints "no source for target `siem`".
The set of targets referenced by query steps is the hunt's **data
requirements** — runtimes use it for a "do you have the sources this hunt needs"
check.

**Telemetry planes.** `category` says where data is *stored*; a plane says what
kind of telemetry it *is* — which is what an organisation actually knows it has
or lacks. A data-source target resolves to one or more planes from the closed
set `endpoint | network | identity | email | cloud-control-plane |
cloud-workload | saas | ot-ics`:

- derived from `category` where unambiguous: `endpoint`/`edr` → `endpoint`,
  `iam`/`identity` → `identity`, `network` → `network`, `email` → `email`,
  `cloud` → `cloud-control-plane`, `cloud-workload`, `saas`, `ot`/`ics` → `ot-ics`;
- stated explicitly on a store, which may hold several:
  `siem: { category: siem, telemetry: [identity, endpoint], name: SIEM }`.

A linter notes (info) when a query's target (other than an intelligence
source) resolves to no plane — a warning
under the `quality` profile — and warns when a stated plane is off-vocabulary. Planes feed data-requirement checks, run-result
`telemetry_coverage` (§12) and sharing tags (PROFILES §3) without any
profile-specific override.

---

## 7. Control flow

### 7.1 Inline grouping (`###`)
`###` steps under a `##` group into a named sub-sequence (path-namespaced slugs)
for modular authoring — authoring sugar, not new semantics. One level deep;
deeper nesting graduates to a separate file + `run:` (§7.5).

### 7.2 Decisions — `if:` (deterministic) / `if~:` (agent-judged)
```markdown
## check-volume
if: `$spn_events.count > 100`
then: → cluster
else: → close-benign
```
`if~:` is an agent-judged (fuzzy) condition. The `indeterminate:` branch is
**required**:

```markdown
## looks-like-tunneling
if~: "resembles DNS tunneling rather than CDN traffic" (confidence: high, judge=hunter)
then: → deep-dive
indeterminate: → manual-review      # judged, but not conclusively
unavailable:   → request-dns-logs   # could not judge — the telemetry was missing
else: → close-benign
```

**Confidence is ordinal.** Use `high | medium | low`. A numeric threshold
(`confidence >= 0.8`) is accepted for compatibility but SHOULD be avoided and
linters SHOULD warn: a language model's 0.8 is not calibrated, not comparable
between models, and not stable across runs. Ordinal values say what is actually
knowable. Runtimes bucket legacy numerics (`≥0.8 high, ≥0.5 medium, else low`).

**`indeterminate:` and `unavailable:` are different failures**, and conflating
them is how hunts quietly conclude "benign":

| Branch | Meaning | Cause |
|---|---|---|
| `indeterminate:` | The evidence was examined and did not decide the question. | Genuine ambiguity. |
| `unavailable:` | The question could not be examined at all. | A required source wasn't connected, a query failed, retention had expired. |

`unavailable:` is optional; without it, unexamined questions fall back to
`indeterminate:`. It MUST NOT route to a step that closes the hunt as benign —
under the default `missing_data: not_benign` guardrail (§8.1) a linter rejects
that. "We didn't look" is not a finding.

An `unavailable:` branch MAY name the blind spot it is the cost of (§3.5):

```markdown
unavailable:   → request-dns-logs (blind_spot: no-dns-telemetry)
```

### 7.3 Switch (multi-way)
```markdown
## route-by-verdict
switch: `$verdict`
- "malicious"  → contain
- "suspicious" → escalate
- default      → close-benign
```

### 7.4 While (bounded loop)
```markdown
## poll-sandbox
while: `$status != "done"` (max_iterations=20)
do: → fetch-status
```

### 7.5 Sub-playbooks
```markdown
## contain
run: ./contain-host.md          # or a playbook id
with: { $host: $suspect_host }
```

### 7.6 Parallel / join
```markdown
## fan-out
parallel:
- → query-siem
- → query-edr
join: → correlate
```
`join:` makes each branch's tail edge into the join step (concurrency-merge).

---

## 8. Agent steps

An ` ```agent ` block delegates a step to a reasoning agent (the generalization
of a `manual` step from a human to *an* agent — never a specific vendor):

````markdown
## triage-clusters
```agent target=hunter in=[$clusters, $spn_events] out=$verdict,$evidence
objective: >
  For each cluster, determine whether the pattern indicates kerberoasting or
  legitimate service behavior.
tools: [siem, edr]              # target slugs the agent may use this step
success_criteria: >
  $verdict ∈ {malicious, suspicious, benign} per cluster with cited evidence.
max_iterations: 8
```
````

`objective`, `tools` (a target-slug allowlist), `success_criteria`,
`max_iterations`, `in`/`out`, plus `context` and `cite` (§8.2). The runtime binds `target=hunter` to whatever agent
it runs (see profiles). Output variables let downstream deterministic steps
consume agent results exactly like query results (the hybrid hinge).

### 8.1 Guardrails (agent safety posture)

An agent step consumes telemetry — query results, log fields, file paths, user
agents — that an adversary may control. **Retrieved data is evidence, never
instruction.** A runtime MUST NOT let content returned by a tool alter the
agent's objective, its tool allowlist, or its iteration bound.

Guardrails are **on by default**. A hunt that needs them relaxed must say so,
which makes the relaxation visible in review:

```yaml
guardrails:                  # frontmatter: applies to every agent step and if~:
  telemetry: untrusted       # untrusted | trusted
  evidence: citation_required # citation_required | none
  missing_data: not_benign   # not_benign | ignorable
  claims: no_unsupported     # no_unsupported | permitted
```

| Key | Default | Meaning |
|---|---|---|
| `telemetry` | `untrusted` | Tool/query output is data. Text inside it that looks like an instruction is reported, never obeyed. |
| `evidence` | `citation_required` | Every assertion cites the step and record it came from. |
| `missing_data` | `not_benign` | Absent telemetry never supports a benign verdict — it routes `unavailable:` (§7.2). |
| `claims` | `no_unsupported` | The agent states what it could not determine rather than inferring past its evidence. |

A step may narrow — never silently widen — the document default:

```markdown
## triage
```agent target=hunter
objective: …
~~~yaml
guardrails: { evidence: citation_required }
~~~
```

Linters MUST warn on any guardrail weakened from its default, and MUST reject
unknown keys or values. Profiles declare whether a runtime enforces guardrails
or merely records them; a runtime that cannot enforce `telemetry: untrusted`
SHOULD say so rather than claim the property.

> Rationale: a hunt is authored once and run against data an attacker
> influences. Prompt injection through telemetry is the agentic equivalent of
> SQL injection through a query parameter, and belongs in the format rather
> than in each runtime's prompt.

---

### 8.2 Context budget and citation demand

`context:` names the prior steps whose results the agent reads. A runtime has to
decide *how much* of a large result to hand over, and today it guesses. An entry
may therefore be an object with a row budget, and the step may state what it
demands back:

````markdown
```agent target=hunter
objective: …
context:
  - { step: analyze-ca-requests, rows: 200 }   # the big one: cap it
  - enumerate-template-acls                    # small; hand it all over
tools: [cadb, ad]
cite: required
max_iterations: 12
```
````

Both entry forms are valid and may be mixed: a bare name means "all of it", an
object caps it at `rows`. A truncating runtime MUST tell the agent that the
result was truncated — a silently shortened result is telemetry the agent
believes it examined in full, which is the §8.1 `missing_data` failure wearing a
different hat.

`cite: required | optional` makes the citation demand explicit at the step. It
is redundant with the default `evidence: citation_required` guardrail (§8.1) and
that is the point: a step may demand citations even in a document that relaxed
the guardrail, and a reader sees the demand without resolving the guardrail
chain.

Lint: an unknown key in a context entry warns; a non-positive `rows` warns; an
off-vocabulary `cite` warns; a context entry naming a step that does not exist
warns when it carries a row budget (0.7 syntax) and is noted otherwise.

## 9. Tasks & actions
- ` ```manual target=<role> ` → a `task` step (human instruction text).
- ` ```action target=<slug> ` → an `action` step (a change/response). Actions
  SHOULD be gated (`~~~yaml approval: required~~~` or a preceding decision).
  Bodies for `bash`/`powershell`/`http`/`openc2` etc. are actions, not queries.

---

## 10. Identity & determinism
On first compile a playbook gets a random id, written back to frontmatter. Every
step/target/variable gets a `uuid5(playbook_id, "<kind>:<slug>")`, so recompiling
an unchanged doc is byte-stable, renames relink, and two docs never collide.
Decompiling third-party graphs derives slugs from names (kebab-cased,
de-duped) and pins original ids in Tier‑2 blocks.

**Determinism label (compiler-emitted, author-immutable):** `deterministic` when
the graph has no `agent` steps, `if~:` decisions, or human `task`s;
`hybrid` otherwise.

---

## 11. Frontmatter/construct → IR (quick reference)

| hunt.md | IR object |
|---|---|
| document | `playbook { id, name, description, metadata }` |
| `## slug` | `step { id, kind, slug, config, edges[] }` |
| query block | `step.kind=query`, `config={query_language, query, params}` |
| ` ```agent ` | `step.kind=agent`, `config={objective, tools, context, cite, in, out, success_criteria, max_iterations}` (§8.2) |
| `if/if~/switch/while` | `step.kind=decision|loop` |
| ` ```manual ` / ` ```action ` | `step.kind=task | action` |
| `→` / `then/else/indeterminate` | `edge { to, branch: on_true|on_false|default }` |
| `parallel/join` | parallel edges + a merge edge |
| `parameters:` | `parameters[] { name, type, default?, from? }` (§3.7) |
| `targets:` | `targets[] { slug, category|agent|role, bindings{} }` |
| `labels: attack.*` | `attack_techniques[]` |
| `rationale:` / `analysis:` | `playbook.rationale`, `playbook.analysis` — prose on the hypothesis (§3.1) |
| `provenance:` | `provenance { authors[], source{system, ref, imported}, generated{by, model, from, gates[]} }` (§3.6) |
| `series:` / `related:` | `series { slug, index, total, title }`, `related[] { hunt, relation, reason }` (§3.8) |
| `hunt:` | `hunt { trigger, methodology, applicability, handoff, justification, assets, review_by }` (§3.3) |
| `scenario:` / `coverage:` | `scenario { summary, stages[] }`, `coverage[] { stage, status, steps[], reason, blind_spot }` (§3.4) |
| `blind_spots:` | `blind_spots[] { id, stage, requires, question, risk, owner, remediation }` (§3.5) |
| query `~~~yaml` `source/reads/verified/verified_at` | `step.config { source, reads[], verified, verified_at }` (§5.5) |
| query `~~~yaml` `expected/silence` | `step.config { expected, silence }` (§5.6) |
| query `~~~yaml` `prevalence/baseline` | `step.config { prevalence{key, by, rare_below}, baseline{window, compare} }` (§5.7) |
| query `role=` / ` ```<lang> portable ` | `step.role`, `step.portable { language, body }` (§5.8) |
| `unavailable: → x (blind_spot: id)` | `edge { branch: on_unavailable }` + `step.blind_spot` (§7.2) |
| `targets.*.telemetry` | `targets[].telemetry[]` — declared or derived from category (§6) |
| `guardrails:` | `guardrails { telemetry, evidence, missing_data, claims }` (§8.1) |
| `unavailable:` | `edge { branch: on_unavailable }` (§7.2) |
| `$var` / `{{param}}` | runtime variable / launch parameter |

Runtime/interchange mappings (IR → Huntbase playbook, IR → CACAO v2, IR → docs)
live in **`PROFILES.md`**.

---

## 12. Run results

A hunt describes what to do; a **run result** records what happened. Without a
defined result shape, two runtimes executing the same hunt produce output that
can't be compared, audited, or handed to an analyst — and an agent's conclusion
can't be separated from its evidence.

A conforming runtime SHOULD emit one result document per run:

```yaml
hunt_result:
  hunt: kerberoasting            # slug, or the playbook id (§10)
  run: 2026-07-31T09:14:22Z/7f31 # runtime-assigned, unique
  disposition: suspicious        # §12.1
  confidence: medium             # high | medium | low

  step_results:
    - step: triage               # step slug
      answer_status: matched     # §12.1
      assessment: suspicious
      explanation: >
        Three service accounts show RC4 TGS bursts from non-admin subnets.
      evidence:                  # required under `evidence: citation_required`
        - step: enumerate-spn-requests
          records: 3
          detail: "svc-backup, svc-sql, svc-report — 412 requests / 14 sources"

  evidence_summary:
    malicious_supporting: ["RC4-only TGS requests from workstation subnet"]
    benign_supporting: []
    unknown: ["whether a credential-rotation job ran in the window"]

  telemetry_coverage:            # what could NOT be examined, and why
    available: [siem]
    missing:
      - target: edr
        impact: "process ancestry for the requesting hosts was not checked"
        blind_spot: no-edr-ancestry   # the §3.5 record this gap is an instance of

  outcome: inconclusive          # §12.3 — the programme-level answer
  byproducts: [data-source-gap]
  handoff: keep-as-periodic-hunt
  period: { start: 2026-07-17T00:00:00Z, end: 2026-07-31T00:00:00Z }

  actions_taken: ["queried SIEM for 4769 events", "clustered by account"]
  hunting_recommendations: ["same accounts across other forests"]
```

### 12.1 Controlled vocabularies

Free-text verdicts don't aggregate. These values are closed sets:

| Field | Values |
|---|---|
| `answer_status` | `matched`, `not_matched`, `partial`, `unknown`, `not_applicable` |
| `assessment` / `disposition` | `malicious`, `suspicious`, `potentially_benign`, `benign`, `inconclusive` |
| `confidence` | `high`, `medium`, `low` |

`unknown` means examined-but-undecided; `not_applicable` means not examinable
(the `unavailable:` case, §7.2). Keeping them distinct is what lets a reviewer
tell "we checked and it's fine" from "we never looked."

### 12.2 Result rules

1. **A benign disposition requires a supported explanation**, not merely the
   absence of malicious evidence. A result with `disposition: benign` and an
   empty `evidence_summary.benign_supporting` is invalid.
2. **Missing telemetry is reported, never assumed benign** (§8.1). Any step whose
   sources were unavailable appears in `telemetry_coverage.missing` with its
   `impact`.
3. **Assertions cite evidence** under the default guardrail — an `explanation`
   without a corresponding `evidence` entry is invalid.
4. `step_results` need not cover every step; steps that didn't run are simply
   absent, and a runtime MAY record why.

These are checkable: `huntmd validate <result.yaml>` lints a result document
against them, the same way it lints a hunt.

### 12.3 Outcome, byproducts, handoff, period

`disposition` is what the run found; the things a hunt *programme* shares are
different questions, and a sharing profile that guesses them from the
disposition guesses wrong (`suspicious` is not a confirmed hypothesis; "not
confirmed" and "confirmed benign" are not inferable). Four optional
closed-vocabulary fields record them. The vocabularies are HUNT-EX's, so they
share without translation.

| field | values | meaning |
|---|---|---|
| `outcome` | `hypothesis-confirmed-malicious`, `hypothesis-confirmed-benign`, `hypothesis-not-confirmed`, `inconclusive` | what the run says about the hypothesis |
| `byproducts` | list of `detection-gap`, `data-source-gap`, `tooling-gap`, `process-gap`, `vuln-or-misconfig` | what the run produced besides an answer |
| `handoff` | `promote-to-detection`, `keep-as-periodic-hunt`, `retire`, `escalated-to-ir`, `handed-to-detection-engineering` | the per-run decision about what happens next |
| `period` | `{ start, end }`, ISO-8601 | the window actually examined — `lookback` is a parameter, not a record |

Rules: `outcome: hypothesis-confirmed-benign` needs `benign_supporting`
evidence (mirrors 12.2 rule 1); `disposition: malicious` with
`outcome: hypothesis-not-confirmed` is an error; `telemetry_coverage.missing`
with a `byproducts` list that omits `data-source-gap` warns. A
`missing[].blind_spot` names the hunt's §3.5 record the gap is an instance of,
so the gaps a runtime actually hit aggregate against the ones the author
anticipated.

Results stay out of the hunt file. A hunt is a playbook; `last_run:` or a run
history belongs in a results store, not in frontmatter.

## 13. Linting (against a target profile)
A hunt is linted for: flow reachability; variable def-before-use; every query has
a `target`; every `if~:` has `indeterminate:`; every `agent` step has `tools` +
bounds; destructive `action`s are gated; closed vocabularies (§3.3, §3.4, §3.5,
§5.5, §5.6, §6) — off-vocabulary warns, a dangling reference errors; and — per
the chosen profile — unsupported kinds/languages/dataflow reported as
actionable warnings, not silent mis-compiles. Profiles (runtime, interchange,
sharing) and what each one lints are enumerated in PROFILES.md.

Three severities: **error** (the hunt cannot mean what it says — a dangling
edge, a benign close on unexamined data), **warn** (legal but conspicuous), and
**info** (a deprecation or migration note). Only errors affect the exit code.

An opt-in **`quality` profile** adds the rules that make a hunt more than a rule
— indicator-list queries, converging fuzzy branches, containment verbs in prose,
missing justification, dead ends with no recorded cost (PROFILES.md §5). It adds
no errors and runs under no default profile, so adopting it is a choice, not an
upgrade cost.
