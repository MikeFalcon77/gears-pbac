# gears-pbac

A demo that tests one idea: services evaluate policies in-process on the hot
path, and the data a policy needs ("facts") comes from other gears with an
explicit freshness guarantee per fact.

Built on gears-rust: `toolkit-policy-evaluation` (Rego via regorus),
types-registry (GTS), `#[toolkit::gear]`, `ClientHub`.

> All GTS ids, event names and type names in this repo
> (`gts.cf.pbac._.policy.v1~`, `PolicyV1`, `UseModelPolicyV1`, `PolicyChanges`, ...)
> are examples. They may change once agreed with the types-registry and
> event-broker owners.

## Run

Needs a `../gears-rust` checkout (path dependencies).

```sh
cargo run --release -p pbac-demo   # 8-step walkthrough + latency numbers
cargo test --workspace --locked    # unit, integration, compile-fail tests
cargo run -q -p pbac-demo -- --contracts  # JSON schemas and admission inputs
```

[Architecture diagrams](docs/gears-pbac%20architecture.html) · [Dark PNG](docs/architecture-dark.png)

## Goals and how the code meets them

| Goal | How |
| --- | --- |
| No hidden remote calls on the hot path | A call that may wait on a provider has to be `.await`ed. The `.local()` terminal is a plain `fn`, so it cannot do I/O: if a fact is not cached fresh enough it fails closed with `NotLocallySatisfiable`. It compiles only for `local` policies. |
| Clear what is checked | A policy contract is a Rust type: request struct, typed decision, declared facts. Every verdict carries `Evidence`: source, age and revision of each fact, and the implementation that decided. |
| Easy to define | `#[derive(Fact)]`, `#[derive(Policy)]`. A provider is one line in the owning gear's `init`. Wiring gaps fail startup. |
| Change policies without a rebuild | Implementations are GTS instances in types-registry, selected through an operator manifest and swapped together at runtime. |

## Layout

```
libs/pbac/            core: facts, consistency, fact cache, policy runtime, GTS base type
libs/pbac-macros/     derive(Fact), derive(Policy)
gears/pbac-runtime/   one PolicyRuntime per process; syncs implementations from types-registry
gears/accounts/       gear A: users. Facts user_profile (30s + revision invalidations), user_lockout (live). Contract open_session
gears/models/         gear B: model catalog. Fact model_card (60s). Contract use_model (reads A's and B's facts)
gears/chat/           gear C: enforces both contracts in its domain calls. Depends on SDKs only
apps/pbac-demo/       boots types-registry + the gears in-process, walkthrough, tests
docs/                  architecture diagrams and dark PNG export
```

## Code

A fact, owned by gear A (`accounts-sdk`):

```rust
#[derive(Debug, Clone, Serialize, Deserialize, Fact)]
#[fact(source = "accounts", name = "user_profile", key = UserId, max_staleness = "30s")]
pub struct UserProfile { pub tenant_id: TenantId, pub roles: BTreeSet<Role> }
```

A policy contract, owned by gear B (`models-sdk`). The GTS type is the
contract's identity in the registry; the Rust type is its meaning:

```rust
#[gts_type_schema(base = PolicyV1, type_id = gts_id!("cf.pbac._.policy.v1~cf.models._.use_model.v1~"), ..)]
pub struct UseModelPolicyV1;

#[derive(Serialize, Policy)]
#[policy(contract = UseModelPolicyV1, action = "use", resource = "models.model",
         decision = UseModelDecision, document = contract_document, local)]
#[policy(fact(user: UserProfile = subject))]
#[policy(fact(model: ModelCard = model_id))]
pub struct UseModel { #[policy(resource_id)] pub model_id: ModelId, pub requested_tokens: u32 }
```

The default implementation ships in the same SDK as a GTS instance
(`gts_instance!` with `rego: include_str!("../policies/use_model.rego")`).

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

## Policy implementations in types-registry

| GTS level | Example id | Where |
| --- | --- | --- |
| Base type | `gts.cf.pbac._.policy.v1~` (`id, rego, entrypoint, priority, contract`) | `libs/pbac/src/gts.rs` |
| Contract (derived type) | `…~cf.models._.use_model.v1~` | `models-sdk/src/gts.rs` |
| Implementation (instance) | `…~cf.models._.use_model.v1~cf.models._.default.v1` | same file; more at runtime |

### Publishing and activating a policy

1. Export the SDK contracts with `cargo run -q -p pbac-demo -- --contracts`. Each has JSON schemas for the serialized request, fact aliases and decision, plus complete allow and deny inputs. A model grant requires an unsigned token ceiling. The runtime decodes every decision with the SDK type.
2. Publish each candidate under a new GTS instance ID. Registry admission checks the envelope. The runtime compiles Rego, screens builtins, checks statically visible fact paths and runs the contract examples with the production evaluator and decoder. The legacy `priority` field remains valid metadata.
3. As the platform operator, set one pin per linked contract in the [activation manifest](apps/pbac-demo/manifest.json). Each pin contains the instance ID and the lowercase SHA-256 of the UTF-8 entrypoint, one zero byte and the exact Rego bytes. Configure `gears.pbac-runtime.config.manifest` with an absolute file path. Include the approved entrypoint, Rego bytes and registry resource version in each pin’s `snapshot`. Give the runtime read access and grant replacement rights to the operator. The demo copies its shipped manifest to a private temporary directory per run.
4. Write the complete manifest next to the active file and rename it over the active file. A notice or periodic reconcile rereads the pins. Each pinned registry instance must exist under its declared contract. If its content changes, the runtime can use the operator snapshot after verifying its digest and admission. This also works on cold startup. Older manifests without snapshots require matching registry content. Deleting a pinned instance prevents activation. The runtime commits the set in one atomic swap. Requests already in progress finish against the version they selected.
5. Inspect `PolicyRuntime::active()` for the instance, store version and digest. `PolicySync::rejected()` describes rejected candidates and `last_rejection()` returns the reason and observation time of the current activation failure and clears on the next successful selection. A running process retains its previous set after a failure. A fresh process with an invalid mandatory pin fails startup. To roll back, repin the retained previous artifacts and reconcile before removing unused versions.

Registry reads use ETags and per-call deadlines. Notifications are advisory. The demo sends them directly. The periodic reconcile (30 seconds by default) covers a lost notice, and failed syncs retry with exponential backoff from 1 to 60 seconds. The demo registry uses in-memory SQLite. A deployed operator must retain the referenced artifacts and distribute the same manifest to replicas with the same linked SDK contracts. Binaries with different contract sets need separate manifests. Each process observes and commits updates independently.

## Freshness and enforcement

| Operation | Data and guarantees |
| --- | --- |
| `UseModel.local()` via `check` or `evaluate` | Uses only eligible cached facts. Missing, expired or insufficiently recent data fails the call. |
| Awaited `UseModel` | Resolves missing facts in parallel. Concurrent reads of one key can share a fetch. Different keys with equal requirements can share a batch of up to 32. |
| Open chat session | Evaluates `OpenSession` with a live lockout fact. Before accepting a Rego grant, the SDK guard requires that same observation to explicitly show an unlocked account. The session belongs to the subject and tenant that opened it. |
| Send chat message | Checks session ownership, reads lockout live through the accounts session guard and caps the grant at the smaller of the requested tokens and the model permit. Missing account data yields a generic account-unavailable error. Every successful send incurs a live read, including on a warm model cache. A blocked subject or failed guard cannot send. |
| Grant/revoke role or change lockout | Checks the actor's current Admin role, lockout and tenant against the authoritative directory under the same write lock as the mutation. The last active tenant admin cannot be demoted or locked. Foreign and absent targets produce the same lookup error. Denied writes produce no revision or event. |

The provider, policy and caller contribute freshness requirements. A caller can tighten them. A token contains a minimum snapshot revision per source. Separate reads, including two facts from the same source, can observe different instants. Put an invariant that requires one snapshot into a single source-owned fact. The subject, action and resource follow the AuthZEN input model. The public interface is an in-process Rust API.

An accounts change delivers a key and inclusive minimum revision. Stale or repeated notifications cannot refresh a value. A new generation detaches previous in-flight reads. A call started after the notification fetches a sufficient revision or fails closed. A caller holding the write token can require that revision before the notification arrives. Direct catalog warmup carries the original observation time. At evaluation the runtime rechecks the age of cached and joined data. A check's own live read counts as fresh by age and must still meet its revision requirement.

Each fact type has up to 4,096 cached values and tombstones combined and 256 active reads. Eviction retains a conservative revision floor for future misses. This can force unrelated keys of that fact type to wait for a sufficiently advanced source. Live-only facts retain revision floors and never cache values. At capacity the caller receives `FACT_READ_CAPACITY` (503, retry after one second). `stats()` exposes hits, misses, joins, provider calls, provider keys, evictions, dropped stale writes and overloads. Timeouts default to 250 ms per provider call and the Rego evaluation budget defaults to 5 ms.

## Measurements

Release build on Apple M5 Pro, two policies, one process, mock provider latency of 20 ms. The warm model check, full chat operation and cold multi-key workload measure different paths.

| Workload | Observed in one run |
| --- | --- |
| 10,000 warm local model decisions | p50 11 µs, p99 19 µs |
| 1,000 sequential warm chat sends | 22.571 s total, 1,000 live lockout calls |
| 128 distinct cold users checked concurrently | 24.792 ms, 4 profile provider calls for 128 keys |

## Prototype boundaries

Event-broker delivery, persistent stream positions, metrics export and artifact distribution are integration work. Static Rego path checks cover visible top-level fact fields. SDK examples cover grants, wrong tenants, missing roles and contract-specific disabled or locked states, and runtime decoding protects other branches. Cache capacities limit entry counts. Payload sizes also affect process memory. The real types-registry runs in the demo with manually driven gear lifecycle and no HTTP host.
