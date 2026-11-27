# gears-pbac

A demo that tests one idea: services evaluate policies in-process on the hot
path, and the data a policy needs ("facts") comes from other gears with an
explicit freshness guarantee per fact.

Built on gears-rust: `toolkit-policy-evaluation` (Rego via regorus),
types-registry (GTS), `#[toolkit::gear]`, `ClientHub`.

> All GTS ids, event names and type names in this repo
> (`gts.cf.pbac._.fact.v1~`, `gts.cf.pbac._.policy.v1~`, `PolicyChanges`, `pbac-check`, ...)
> are examples. They may change once agreed with the types-registry and
> event-broker owners.

## Run

Needs a `../gears-rust` checkout (path dependencies).

```sh
cargo run --release -p pbac-demo   # 12-step walkthrough + latency numbers
cargo test --workspace --locked    # unit, integration, compile-fail tests
cargo run -q -p pbac-demo -- --contracts  # fact and contract GTS types, as the registry gets them
cargo run -q -p pbac-check -- help        # CI checks: verify, impact, readers, export, manifest
```

[Architecture diagrams](docs/gears-pbac%20architecture.html) · [Dark PNG](docs/architecture-dark.png)

## Goals and how the code meets them

| Goal | How |
| --- | --- |
| No hidden remote calls on the hot path | A call that may wait on a provider has to be `.await`ed. The `.local()` terminal is a plain `fn`, so it cannot do I/O: if a fact is not cached fresh enough it fails closed with `NotLocallySatisfiable`. It compiles only for `local` policies. |
| Clear what is checked | Facts and contracts are GTS types in types-registry: a fact type has the schema of its value, its key and its freshness; a contract references the facts it reads by GTS id (`$ref`). The consumer keeps a typed request and decision. Every verdict carries `Evidence`: source, age and revision of each fact, and the implementation that decided. |
| A fact change does not silently break someone else's policy | The same checks (V1–V6, `libs/pbac-verify`) run in the fact owner's CI (`pbac-check impact`), in the policy author's CI (`pbac-check verify`), before activation and whenever a fact's registry type changes. types-registry refuses an incompatible revision of a fact and deleting a fact a contract still references. |
| Easy to define | `#[derive(Fact)]`, `#[derive(Policy)]`, examples as JSON next to the Rego. A provider is one line in the owning gear's `init`. Wiring gaps and an SDK out of step with the registry fail startup. |
| Change policies without a rebuild | Implementations are GTS instances in types-registry, selected through an operator manifest and swapped together at runtime. |

## Layout

```
libs/pbac/            core: fact caches (JSON, by GTS id), policy runtime, GTS base types, derive glue
libs/pbac-macros/     derive(Fact), derive(Policy)
libs/pbac-verify/     V1–V6, readers, impact; no gears dependencies (runtime, CLI and tests use it)
gears/pbac-runtime/   one PolicyRuntime per process; syncs fact/contract types and implementations from types-registry
gears/accounts/       gear A: users. Facts user_profile.v1 and .v2 (30s + revision invalidations), user_lockout (live). Contract open_session
gears/models/         gear B: model catalog. Fact model_card (60s). Contracts use_model.v1 and .v2 (read A's profile by GTS id)
gears/chat/           gear C: enforces the contracts in its domain calls. Depends on SDKs only
apps/pbac-demo/       boots types-registry + the gears in-process, walkthrough, tests
apps/pbac-check/      CLI over pbac-verify for CI
docs/                 architecture diagrams and dark PNG export
```

## Code

A fact, owned by gear A (`accounts-sdk`). The derive publishes it as the GTS
type `gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v1~`: the value schema
from `schemars` with every object level closed (`additionalProperties: false`),
and traits `{key: <schema of UserId>, consistency: "30s"}`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, Fact)]
#[fact(id = "cf.accounts._.user_profile.v1", key = UserId, max_staleness = "30s")]
pub struct UserProfile { pub tenant_id: TenantId, pub roles: BTreeSet<Role> }
```

A policy contract, owned by gear B (`models-sdk`). It reads B's own fact by
Rust type and A's fact by GTS id, so `models-sdk` does not depend on
`accounts-sdk`. The derive publishes the contract type
`gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~` with `$defs.request` and
`$defs.decision` (from `schemars`), `$defs.facts` (one `$ref` per fact) and
traits (`action`, `resource_type`, `local`, `fact_keys`, `examples`):

```rust
#[derive(Serialize, JsonSchema, Policy)]
#[policy(contract = "cf.models._.use_model.v1", action = "use", resource = "models.model",
         decision = UseModelDecision, local, examples = "policies/use_model.examples.json")]
#[policy(fact(user = "cf.accounts._.user_profile.v1", key = subject))]
#[policy(fact(model = ModelCard, key = model_id))]
pub struct UseModel { #[policy(resource_id)] pub model_id: ModelId, pub requested_tokens: u32 }

pbac::implementation! {
    pub const USE_MODEL_DEFAULT = "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.models._.default.v1",
    contract: "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~",
    rego: include_str!("../policies/use_model.rego"),
    tests: include_str!("../policies/use_model_test.rego"),
}
```

Examples are JSON next to the Rego: a complete input and its expected
decision, then variations as patches of dotted paths:

```json
[{"name": "developer_on_premium", "input": {"subject": {...}, "resource": {...}, "facts": {...}}, "allow": true},
 {"name": "model_disabled", "patch": {"facts.model.enabled": false}, "allow": false}]
```

For a fact named by Rust type, the key conversion and `local` (only cacheable
facts) are compile-time checks. For a fact named by GTS id they are load-time
checks. The runtime takes each key from the AuthZEN input by the path the
contract declares (`subject.id`, `resource.properties.model_id`), so it needs
no Rust type for any fact.

Calling a policy. This layer sits next to the existing gears authorization
(`authz-resolver` and `PolicyEnforcer::access_scope`), which is unchanged; it
answers domain questions that depend on facts, like "may this user call this
model". One builder, two intents, two terminals:

```rust
// check: enforce. A Permit, or CheckError::Denied (403) / CheckError::Undecided (fail closed).
// `.await` uses cached facts that are fresh enough and fetches only the missing ones.
let permit = self.pdp.check(ctx, &UseModel { model_id, requested_tokens }).await?;
let tokens = permit.max_output_tokens;               // Permit<D> derefs to the typed decision

// `.local()`: synchronous, cache only, never I/O; compiles only for `local` policies.
let permit = self.pdp.check(ctx, &request).local()?;

// evaluate: report, do not enforce (e.g. "show this button?"). Allowed or not is a value.
let verdict = self.pdp.evaluate(ctx, &request).await?;

// Freshness modifiers work with both intents and both terminals.
let permit = self.pdp.check(ctx, &request).at_least(&token).await?;
```

The shape follows common Rust practice: report vs enforce as in Cedar / AWS
Verified Permissions vs Oso `authorize` and gears `PolicyEnforcer`; an
awaitable builder with a sync terminal as in the mongodb driver; freshness as
a call modifier as in SpiceDB clients.

## Facts, contracts and implementations in types-registry

| Entity | GTS id | What it is | Published by |
| --- | --- | --- | --- |
| Fact base | `gts.cf.pbac._.fact.v1~` | abstract; traits schema `key`, `consistency` | `libs/pbac` |
| Fact | `…fact.v1~cf.accounts._.user_profile.v1~` | value schema (closed) + traits | `accounts-sdk` (`#[derive(Fact)]`) |
| Policy base | `gts.cf.pbac._.policy.v1~` | abstract; implementation fields `rego`, `entrypoint`, `tests` + traits schema | `libs/pbac` |
| Contract | `…policy.v1~cf.models._.use_model.v1~` | `$defs` with `$ref` to facts + traits | `models-sdk` (`#[derive(Policy)]`) |
| Implementation | `…use_model.v1~cf.models._.default.v1` | Rego, entrypoint, tests | owner (`pbac::implementation!`) or control plane |

Facts are major-only, like every `gts.cf.*` type (types-registry ADR-0004).
A compatible change is a new revision of the same id. types-registry checks
it backward-compatible, and every `$ref` to it floats to the new revision.
Fact objects are generated closed, and that is what makes a new optional
field compatible: on an open level, declaring a property narrows what the
level accepts (GTS §4.4). An incompatible change, such as a rename, is a new
major (`user_profile.v2~`), served next to v1. Because a contract references
its facts with `$ref`, types-registry refuses to delete a fact that a contract
still reads, and `dry_run` gives the same answer without deleting anything.

At `post_init`, the runtime reads every fact and contract type from the
registry. It checks each contract linked into the process against its
registry definition: the Rust request must be accepted by the registry
request schema, every registry decision must be decodable by the Rust type
(`gts::schema_evolution`), and `local` and the fact bindings must be equal. A
mismatch fails startup.

## Verifying Rego against fact schemas

`libs/pbac-verify` runs six checks. Each is an error that blocks activation,
except V5, which is a warning unless a threshold is set.

| # | Check | Catches |
| --- | --- | --- |
| V1 | Every statically visible input path exists. A fact read as a whole value (bound to a variable) is a warning, because fields read through the variable are not visible to the check. `facts.<alias>.…` is resolved through the fact schema at any depth (`$ref`, nested `properties`, `items`, `additionalProperties`, `allOf`/`anyOf`/`oneOf`). `resource.properties.…` is resolved through the request, and `subject`/`action`/`resource` through the AuthZEN envelope. Each failure comes with a hint (`did you mean max_output_tokens?`) | `model.nmae`, a removed or renamed field at any depth, an undeclared fact alias |
| V2 | The contract's examples decide as expected; the decision validates against the contract's decision schema and decodes with the SDK type | changed semantics, malformed decisions, a missing token ceiling |
| V3 | The implementation's `tests` module: every `test_*` rule is true (as with `opa test`) | logic of one implementation |
| V4 | For each fact, a generated value with only its required fields and one with every field, on top of the first example: no error and a defined decision. And with each fact field the implementation reads removed from an example, a deny example must not become allow (an error); an allow example that stays allow is a warning | `undefined` instead of deny, crashes on optional fields, Rego that fails open when a field is renamed (`not input.facts.user.suspended`) |
| V5 | Line coverage of the implementation by examples, generated inputs and tests (regorus coverage); `min_coverage_percent` turns it into an error | rules nothing exercises |
| V6 | A `local` contract reads no `strong` fact | a live fact on the hot path |

The contract checks also check each fact key: the key's path must exist, and its JSON type must match the fact's key schema. Otherwise the key would never name a value.

Where they run, when accounts changes `user_profile`:

1. **CI of the fact owner.** The PR shows the schema diff. `pbac-check impact --fact <id> --schema <file>` says whether the change is a compatible revision and runs V1–V6 for every implementation of every contract that references the fact. It lists who breaks and which path each one reads. The policies of the fact's consumers act as contract tests of its provider (consumer-driven contract testing).
2. **types-registry admission.** It refuses an incompatible revision and the deletion of a referenced fact; `dry_run` answers the same without writing.
3. **CI of the policy author.** `pbac-check verify --contract <id> --rego <file> [--tests <file>]` runs V1–V6 against the registry snapshot.
4. **Runtime, before activation.** `prepare` runs V1–V6. A failing implementation is not activated, and the last good one keeps serving.
5. **Runtime, when a fact changes.** A notice for a fact or contract type (`PolicyChange::entity("gts.cf.pbac._.fact.v1~…~")`) makes `PolicySync` re-read the types. It then checks again every known implementation whose contract changed or reads a changed fact. On success, the implementation is swapped in with the new plan. On failure, the implementation is marked `degraded` (`PolicySync::health()`), the metrics `SyncStats::degradations` and `SyncReport::degraded` count it, and the reason is logged with the offending path. The implementation stays enforced, with its plan rebuilt from the new definitions. Its Rego is expected to be an allow-list that denies what it cannot read, and V4 refuses implementations that allow when a field they read is missing, so the system fails closed, not open. After startup, a registry contract that no longer matches the linked Rust contract does not stop sync: the previous definitions stay in use, and `PolicySync::schema_mismatch()` and `SyncStats::schema_mismatches` report it. A candidate refused against the old schemas is tried again after a schema change. A fact served in the process is never read looser than its provider's own default, whatever the registry says.

`pbac-check readers --fact <id>` lists which implementation reads which field
(`display_name <- nobody`). A field nobody reads can be dropped in the next
major.

```sh
cargo run -q -p pbac-check -- readers --fact 'gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v1~'
cargo run -q -p pbac-check -- impact  --fact 'gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v1~' \
    --schema apps/pbac-check/fixtures/user_profile.role_ids.json   # exit 1: 2 implementations break
cargo run -q -p pbac-check -- manifest > apps/pbac-demo/manifest.json   # pins the linked defaults
```

The CLI's registry is the GTS documents of the SDKs it links, overlaid with
`--snapshot` (as `export` prints them). `impact` only sees implementations it
links or finds in the snapshot. In a fact owner's CI, pass a snapshot taken
from the deployed registry, or readers in other repositories are missed.

### Publishing and activating a policy

1. Check the candidate with `pbac-check verify` against the contract (`cargo run -q -p pbac-demo -- --contracts` prints the fact and contract types). A model grant requires an unsigned token ceiling. The runtime decodes every decision with the SDK type.
2. Publish each candidate under a new GTS instance ID, optionally with a `tests` module. Registry admission checks the envelope. The runtime compiles the Rego, screens builtins and runs V1–V6 with the production evaluator and decoder. The legacy `priority` field remains valid metadata.
3. As the platform operator, set one pin per linked contract in the [activation manifest](apps/pbac-demo/manifest.json). Each pin contains the instance ID and the lowercase SHA-256 of the UTF-8 entrypoint, one zero byte and the exact Rego bytes. Configure `gears.pbac-runtime.config.manifest` with an absolute file path. Include the approved entrypoint, Rego bytes and registry resource version in each pin’s `snapshot`. Give the runtime read access and grant replacement rights to the operator. The demo copies its shipped manifest to a private temporary directory per run.
4. Write the complete manifest next to the active file and rename it over the active file. A notice or periodic reconcile rereads the pins. Each pinned registry instance must exist under its declared contract. If its content changes, the runtime can use the operator snapshot after verifying its digest and admission. This also works on cold startup. Older manifests without snapshots require matching registry content. Deleting a pinned instance prevents activation. The runtime commits the set in one atomic swap. Requests already in progress finish against the version they selected.
5. Inspect `PolicyRuntime::active()` for the instance, store version and digest. `PolicySync::rejected()` describes rejected candidates and `last_rejection()` returns the reason and observation time of the current activation failure and clears on the next successful selection. A running process retains its previous set after a failure. A fresh process with an invalid mandatory pin fails startup. To roll back, repin the retained previous artifacts and reconcile before removing unused versions.

Registry reads use ETags and per-call deadlines. Notifications are advisory. The demo sends them directly. The periodic reconcile (30 seconds by default) covers a lost notice, and failed syncs retry with exponential backoff from 1 to 60 seconds. The demo registry uses in-memory SQLite. A deployed operator must retain the referenced artifacts and distribute the same manifest to replicas with the same linked SDK contracts. Binaries with different contract sets need separate manifests. Each process observes and commits updates independently.

## Freshness and enforcement

| Operation | Data and guarantees |
| --- | --- |
| `UseModel.local()` via `check` or `evaluate` | Uses only eligible cached facts. Missing, expired or insufficiently recent data fails the call. |
| Awaited `UseModel` | Resolves missing facts in parallel. Concurrent reads of one key can share a fetch. Different keys with equal requirements can share a batch of up to 32. |
| Open chat session | Evaluates `OpenSession` with a live lockout fact. Before accepting a Rego grant, the contract's guard (`#[policy(guard = constrain_open_session)]` in `accounts-sdk`) requires that same observation to explicitly show an unlocked account. The session belongs to the subject and tenant that opened it. |
| Send chat message | Checks session ownership, reads lockout live through `accounts_sdk::SessionGuard` (registered by the accounts gear) and caps the grant at the smaller of the requested tokens and the model permit. Missing account data yields a generic account-unavailable error. Every successful send incurs a live read, including on a warm model cache. A blocked subject or failed guard cannot send. |
| Grant/revoke role or change lockout | Checks the actor's current Admin role, lockout and tenant against the authoritative directory under the same write lock as the mutation. The last active tenant admin cannot be demoted or locked. Foreign and absent targets produce the same lookup error. Denied writes produce no revision or event. |

The provider, policy and caller contribute freshness requirements. A caller can tighten them. A token contains a minimum snapshot revision per source. Separate reads, including two facts from the same source, can observe different instants. Put an invariant that requires one snapshot into a single source-owned fact. The subject, action and resource follow the AuthZEN input model. The public interface is an in-process Rust API.

An accounts change delivers a key and inclusive minimum revision. Stale or repeated notifications cannot refresh a value. A new generation detaches previous in-flight reads. A call started after the notification fetches a sufficient revision or fails closed. A caller holding the write token can require that revision before the notification arrives. Direct catalog warmup carries the original observation time. At evaluation the runtime rechecks the age of cached and joined data. A check's own live read counts as fresh by age and must still meet its revision requirement.

Each fact type has up to 4,096 cached values and tombstones combined and 256 active reads. Eviction retains a conservative revision floor for future misses. This can force unrelated keys of that fact type to wait for a sufficiently advanced source. Live-only facts retain revision floors and never cache values. At capacity the caller receives `FACT_READ_CAPACITY` (503, retry after one second). `stats()` exposes hits, misses, joins, provider calls, provider keys, evictions, dropped stale writes and overloads. Timeouts default to 250 ms per provider call and the Rego evaluation budget defaults to 5 ms.

## Measurements

Release build on Apple M5 Pro, three contracts, one process, mock provider latency of 20 ms. Fact caches are keyed by canonical JSON and store values already encoded, so a warm check serializes the request and its keys and nothing else. The warm model check, full chat operation and cold multi-key workload measure different paths.

| Workload | Observed in one run |
| --- | --- |
| 10,000 warm local model decisions | p50 11 µs, p99 18 µs (before GTS facts, same session: p50 12 µs) |
| 1,000 sequential warm chat sends | 22.545 s total, 1,000 live lockout calls, 0 calls for cached facts |
| 128 distinct cold users checked concurrently | 24.328 ms, 4 profile provider calls for 128 keys |

## Prototype boundaries

Event-broker delivery, persistent stream positions, metrics export and artifact distribution are integration work. V1 sees static paths only: dynamic indexing (`input.facts[x]`) is refused outright, and a path ends at its last static segment. V4 samples two values per fact, not the space of values; its missing-field check fails only a deny example that turns into allow, and warns on allow examples. The schema walker does not follow local `$ref`s: a fact of a recursive type fails V1 under the recursion. A plan reads a locally served fact no looser than its provider's default only for providers registered before implementations are prepared. Examples cover grants, wrong tenants, missing roles and contract-specific disabled or locked states, and runtime decoding protects other branches. `pbac-check` reads a registry snapshot, not a live registry. Fact type changes reach the runtime through the same notices and periodic reconcile as implementations. Cache capacities limit entry counts. Payload sizes also affect process memory. The real types-registry runs in the demo with manually driven gear lifecycle and no HTTP host.

## Open questions

- Should types-registry get a domain validation hook (like a Kubernetes `ValidatingAdmissionWebhook`), so that the impact check of Rego runs in admission and not only in CI and at runtime?
- Should a contract reference a fact's major (proposed, and what major-only `gts.cf.*` types give: the `$ref` floats to each compatible revision) or a pinned minor (types-registry ADR-0004 allows minors as a pinning boundary)?
- Who owns a contract: the resource owner (models, proposed) or the consumer (chat)?
- Format of implementation tests: Rego `test_*` rules (as with OPA, implemented) or JSON examples only?
- How long does an old fact major live, and who switches off its provider? types-registry refuses to delete it while any contract references it.
