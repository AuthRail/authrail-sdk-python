# Python Runtime adapter

The application owns business functions, provider credentials, authenticated
caller/resource lookup and saved workflow state. The SDK signs checks and applies
the sidecar's decisions around those functions. The customer-side Go sidecar owns
rule evaluation and durable report delivery; the AuthRail server owns reviewed
configuration, approvals and retained records. Python does not contain another
policy engine.

## Observe and Enforce

The public API uses asyncio. A normal command-line application can call it through
`asyncio.run`; an async server keeps one client for its application lifetime.

Observe starts the call check independently of the callback. It preserves the
callback's result, exception and cancellation. Result evaluation follows the
call check and uses the original prepared context. Invalid context and delivery
failure are advisory errors, not permission decisions or callback replacements.

Enforce requires evaluated, retained, non-replayed permission and an acknowledged
fresh execution start before invoking the callback. A queued decision cannot
authorize an effect. The result is withheld until its own check passes for the
same Action. Application credentials and alternate tool routes must remain
outside the agent's reach; a local checker cannot close an unrelated bypass.

## Signing and snapshots

Arguments and result objects are bounded at64KiB; prepared context and responses
at128KiB. Complete evaluation requests are bounded at512KiB to carry both objects
with their bounded findings, processing evidence and identity proof.
Input snapshots detach mutable caller objects. Signatures use the same ordered
statements, sorted JSON maps, HTML escaping and number notation as the Go
sidecar. Non-finite values and unsafe Python integers are rejected rather than
silently changing signed values. Executor proofs bind deployment, phase, exact
input, caller attribution and request/business identity. Trace context only
correlates diagnostics.

## Approval and uncertain effects

Approval continuations retain the exact call and decision. The application must
encrypt and tenant-scope them in persistent storage, alongside its workflow state.
Resume claims a one-use permit. Recovery after a lost claim response reads only
an existing permit. Neither path replaces the original arguments or schedules an
agent session. The execution-start acknowledgement still gates the callback.

The callback receives a stable provider idempotency key and recovery identity.
It must persist these before making a provider request. Callback errors,
cancellation during execution and missing completion acknowledgements produce an
unknown outcome. Reconciliation records a provider-confirmed result with the
original identity and never invokes the business function again.

## Guard processing and facts

Guard processing is explicitly registered on Enforce clients. An exact sidecar
plan selects pure, versioned string handlers and exact targets. Unsupported
isolation, missing handlers, overlapping paths, oversized output or a changed
bundle stop the boundary. Processing evidence is signed with the resulting input.
Cancellation-resistant readers/handlers cannot turn a late answer into permission;
application callbacks must still cooperate with cancellation and avoid effects.

Provider and application fact readers perform bounded reads. They verify the
reviewed account/resource identity and report unavailable or untrusted values
without inventing zero balances or passing booleans. Combined Data and contextual
checks refresh registered, required facts once after contextual preparation. Changed
canonical input receives new contextual bindings before evaluation; manual facts
remain application-owned. The exact final checked snapshot binds approvals and
execution receipts. Bundle changes stop reads before resource or credential lookup.
The sidecar applies the reviewed freshness rules. A lookup result alone is not permission.

Contextual extraction sends only application-selected bytes to the configured
model provider using the customer's credential. It does not redact automatically.
Typed answers, uncertainty and bounded provenance go into the signed fact; raw
source bytes and credentials do not. The first model client pins OpenAI Decisions
and GPT-6 Luna. Published Rails determine the outcome.

The Python settings fingerprint matches Go's JSON encoding. The extractor also
recognises existing Node JSON.stringify fingerprints for the exact same validated
question/settings. This handles HTML/line-separator escaping differences without
accepting a different question, model, threshold or output shape.

## Contextual fallback preparation

Before disclosing selected text for Policy Contextual AI, the adapter sends the
normal signed evaluation envelope to local `POST /contextual-requirements`. The
sidecar checks deterministic rules first and returns a v2 plan only for eligible
indeterminate Policy Rails. Known decisions and missing ordinary data do not
become model requests. The plan supplies exact fields without private business
instructions. The sidecar owns the decision; the SDK does not infer eligibility.

The adapter selects only reviewed text fields and preserves Guard disclosure
checks, material bounds, deadlines and bundle fences. A v2 reading proof binds the
exact request, Action version, phase, input, caller, selected material and executor
key. The returned signed outcome is opaque to the adapter and reaches the final
evaluator without any assessment ID or locally invented answer. Trusted AI
uncertainty requires approval; a missing or invalid finding cannot allow execution.
Managed Data refresh still rebinds findings when the canonical input changes.

Published v1 typed-assessment Rails remain readable through the legacy contract.
The separate application-owned Data extraction helpers retain their existing
reviewed question and provenance model.

## Transport and verification

Local clients accept literal loopback HTTP/HTTPS origins only, ignore environment
proxies and do not follow redirects. Provider helpers use fixed reviewed HTTPS
destinations and bounded responses. Safe errors omit credentials, source text and
raw provider bodies. Discovery keys resolve setup identity only.

Conformance fixtures compare canonical input and an existing Go executor proof.
Transport tests verify execution/approval gates and failure behavior. The isolated
Go helper exercises the real sidecar handler with disposable signed rules and
state, including queued reporting. It does not stand in for tenant-backed
approval/payment E2E or independent provider verification. Package publication,
supported-version runtime checks and founder acceptance remain separate gates.

## Fresh preparation and durable waiting

The customer application retains an exact checked call, private original arguments
and a separate execution recovery identity. A denial-only `expectedBundle`
selection is sent to the local sidecar. Only its typed pre-retention configuration
conflict permits one fresh preparation from original input. It never permits
repeating execution start or the business callback. Result preparation may retry
under the same restriction after an effect, with exact executed-input comparison
before refreshed contextual disclosure.

Approval status separates durable state from freshness. Explicit refresh keeps
business identity, replaces applicable automatic facts, uses a new attempt and
retains a new exact review. Older votes and expired permits do not grant that
new request. Standard claim/recovery remains bound to the original checked input.
The matching sidecar source contract is required; released version compatibility
is documented separately in the README.

## Managed session ownership

Session admission, retirement and explicit legacy migration use the existing
adapter-authenticated local listener. The sidecar owns monotonic generations,
active hook sequences and atomic private-journal checkpoints. The SDK includes
generation and sequence in the canonical input digest and reuses the frozen
snapshot for the result. Completed reads compact into verified ordered history
and the latest completed result replay fingerprint; older compacted sequences
cannot become fresh calls. Applications coordinate concurrent preparation using
the sidecar's durable next sequence.

Retirement frees one exact active generation without acknowledging reports,
resolving an uncertain effect or retrying a business callback. Explicit legacy
migration disables the unversioned protocol before freeing its histories; it is
never an automatic admission side effect. The journal belongs to one sidecar
instance. Existing central Action/attempt and evidence owners retain recovery;
these methods do not supply shared storage between replicas.

## Connection identity

Async client factories obtain IDs from adapter-authenticated loopback
`GET /integration-operations`. The reply must describe a current unexpired verified
configuration. Response size and duration are bounded, proxies and redirects are
disabled, and the resolved identity is retained for signing all checks. The
factory owns one HTTP client and closes it if resolution fails. Existing explicit-ID
constructors keep their current behavior. Private keys remain in the application;
deployment credentials remain in the sidecar.

### Targeted Guard redaction

Version-pinned v2 processors replace detected sensitive spans and preserve
surrounding text. Selected credential, email and payment-card categories can
share one exact-target processor. A recognised unterminated private-key block is
removed through the end of the selected text. Reserved identities cannot be
replaced by caller handlers. Existing v1 whole-field processors retain their
original semantics. The sidecar's exact operation/phase plan still owns which
content may change and what evidence is required.
