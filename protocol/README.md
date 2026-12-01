# Embedded service contract

M0 contract owner: changes to this directory require review together with Rust
service and Kotlin client changes. Version 1 is the initial M1 vertical-slice
contract, not an implementation claim. Iced remains the default application.

- [Wire schema](v1/schema.json), [method registry](v1/methods.json), and
  [shared conformance cases](v1/fixtures/cases.json)
- [Semantics and ownership](SEMANTICS.md)
- [Parity acceptance checklist](PARITY.md)
- [Budgets and baseline evidence](BUDGETS.md)

`schema.json` is authoritative for wire structure. `methods.json` associates
request/result schemas, capabilities and admission lanes. SEMANTICS is normative
for temporal behavior that JSON Schema cannot express. Fixtures use synthetic
secrets and opaque handles; never replace them with captured application traffic.

Run `python3 -m pip install -r protocol/requirements.txt` in a disposable virtual
environment, then `python3 tools/check_protocol.py`. The validator checks schema
validity, registry references, request/result matching, positive and negative
fixtures, and error-code/kind consistency. M1 must execute the scenario traces
against the dispatcher; structural validation alone proves no race semantics.

## Model generation and evolution

M1 defines Rust serde structs with `deny_unknown_fields`, validates against this
schema and executes these fixtures. M2 defines equivalent Kotlin
`@Serializable` data classes and sealed envelopes with unknown-field rejection.
Do not generate general-purpose arbitrary JSON maps for screens. Initially use
reviewed hand-authored DTOs: schema generators do not reliably preserve redaction,
zeroization, decimal u64 strings or tagged errors. Both suites consume this same
corpus; add a build-time schema/DTO drift test in each implementation. Managed
secret strings have no deterministic wipe guarantee.

A published major is immutable except additive, negotiated capabilities whose
absence preserves old behavior. Required field changes, counter encodings and
changed cancellation/retry semantics require a new major. A client advertises
supported versions; Rust selects the highest common version. Unknown capability
names are ignored during negotiation, unsupported methods fail explicitly.
Unimplemented optional methods must not be advertised. Only `engine.*` and
`vault.lock` are callable before successful negotiation; `engine.negotiate` is
allowed only once. No domain operations until negotiation succeeds.

Future parity APIs (groups, entry create/delete/move, history, attachments,
generators, settings, sync, biometric enrollment, clipboard and browser approval)
are **not frozen v1 methods**. Their feature task must extend this contract before
implementation, with capabilities and shared fixtures. They cannot be called by
inventing arbitrary JSON in a screen. M0 freezes the M1 slice and the extension
rules, rather than guessing DTOs for unfinished product Phase 4.

## Executable M1 implementation

[`mykeepass-service`](../crates/mykeepass-service/README.md) implements the frozen
v1 slice. Its transport-free conformance runner executes all 23 scenarios against
real engine operations, with explicit native/file/failure/race preconditions and
bindings for synthetic handles and setup-relative counters. The corpus includes
private-key export denial. Native bridge and Kotlin conformance remain M2 work;
M0's native baseline remains open for the M3 performance gate.
