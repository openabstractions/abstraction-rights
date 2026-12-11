# abstraction-rights

*For applications that check a decision and operators who grant rules.
Services that enforce rights read the `Require` paragraph below.*

Rights are permissions: a person gives one program permission to perform one
named action on one resource, inspects that decision, and revokes it without
changing the application. Every protected service checks rights at the resource
boundary. A rule identifies the account, the OS-bound program, the action and
the resource; a registered action grants nothing by itself.
[CONTRACT.md](CONTRACT.md) defines trusted enforcement points, exact rules,
revision and revocation.

**What's new here:** A permission names one proven program: each rule is an
exact program, action and resource, decided at each service boundary, and a
refused first use becomes one question to the person.

## Obtain

- **Go.** `go get github.com/openabstractions/abstraction-rights/go`. The
  module is published under `go/v*` tags (the newest is `go/v0.8.0`). It needs
  the standard library plus
  [abstraction-identity](https://github.com/openabstractions/abstraction-identity)
  (which brings `golang.org/x/sys`).
- **C++.** [cpp/README.md](cpp/README.md).
- **Other languages.** Generated protocol and client packages live in this
  repository and the facade.

Install the runtime first: https://openabstractions.org/adopt.html. It serves
rights and questions through local IPC.

## Decide from an application

```go
package main

import (
	"context"
	"log"

	facade "github.com/openabstractions/abstraction-facade/go"
)

func main() {
	ctx := context.Background()
	rights, err := facade.Discover().ResolveRightsAuthorization(ctx, facade.Requirements{})
	if err != nil {
		log.Fatal(err)
	}
	decision, err := rights.DecideContext(ctx, "abstraction.credentials/apply", "credential:openrouter")
	if err != nil {
		log.Fatal(err)
	}
	log.Println(decision.Outcome) // "permitted", "denied", "not_granted", "unknown_action"
}
```

`DecideContext` derives the subject from the calling program's own native
identity. Only `permitted` authorizes the caller to proceed; every other
outcome refuses. An application reads decisions for actions the runtime
already registered; `RegisterAction` is an operator call made by the service
that owns the action. A resource service deciding on another program's behalf
calls `enforce.Require(ctx, client, peer, action, resource)` from
`github.com/openabstractions/abstraction-rights/go/service/enforce` over the
peer it bound at its own receiving boundary.

Each decision service has its own Go client type, which its resolver returns:

| Resolver | Service | Client and methods |
|---|---|---|
| `ResolveRightsAuthorization` | `authorization@1`: exact action and resource strings | `*client.Client`: `DecideContext`, `DecideForContext`, `DecideForAtLeastRevisionContext`, `ListActionDescriptionsContext` |
| `ResolveRightsAuthorizationV2` | `authorization@2`: typed permissions and selectors | `*api.SelectorAuthorizationClient`: `ListPermissionDefinitions`, `ListPermissionBundles`, `CheckBatch`, `CheckBatchFor`, `CheckLegacyOperationFor`; `WithContext` binds a context |

## Operators

Operators inspect and change exact rules with the installed command line:

```console
openabstractions rights list --json
openabstractions rights decide --action <action> --resource <resource>
openabstractions rights grant --program /absolute/path/to/app \
  --action <action> --resource <resource> --why "operator choice"
openabstractions questions pending
```

The command resolves the runtime's operator profile over IPC. Go callers use
the [client.Operator](https://openabstractions.github.io/reference.html#concept-rights.policy-operator-client)
wrapper through `client.NewOperator` with the selected
`abstraction.rights/operator@1` endpoint. Edits carry the revision read from
the policy; a conflict returns current state, and clients never retry
automatically.

`grant --for downloads` and `grant --for inference` write a bundle of exact
rules for one program, one conditional edit at a time, and report every rule
that landed. The bundles belong to the `openabstractions` runtime program; the
rules they write are ordinary exact rules.

- `downloads` grants `abstraction.job/acceptance.submit` on
  `job:download`, `abstraction.model/lookup` on each
  `--registry`, and `abstraction.credentials/apply` on each `--credential`.
- `inference` grants `abstraction.router/inventory.read` on
  `abstraction.router/inventory`, `abstraction.router/route` on
  `abstraction.router/routes`, `abstraction.job/acceptance.submit` on
  `job:inference`, `abstraction.inference/complete` on `host:<name>` for each
  `--host`, `abstraction.storage/content.write` and `content.read` on
  `output:<profile>` for each `--output` (`image`, `video`, `speech`; the read
  reaches only the program's own results), and `abstraction.credentials/apply`
  on each `--credential`. No input profile is in a bundle: the request that
  consumes an input asks for it.

The [permission journey](https://github.com/openabstractions/abstractions/blob/main/examples/rights-playground/README.md)
walks exact rules, native consent and the selector-aware interfaces: one/all
scope, full-control bundles, Block precedence and effective access after rule
removal.

## Protected actions

Resource services are the enforcement points and return their own typed
`forbidden` or `unavailable` outcomes. **Installed** is
`openabstractions serve runtime`: it decides in its own process against
`rights/decisions.json` in its state directory, through
`DecisionPolicy.Require`. **Library** is the facade runtime's `*FromRights`
helper, which a host composing that service configures with any `Decider`.

| service call | action | resource | host |
| --- | --- | --- | --- |
| config ReplaceUser | `abstraction.config/user.replace` | `abstraction.config/editor@1` | installed |
| logging history read and observe | `abstraction.logging/history.read` | `abstraction.logging/history` | installed |
| model lookup | `abstraction.model/lookup` | requested registry name | installed |
| router Models, Hosts | `abstraction.router/inventory.read` | `abstraction.router/inventory` | installed |
| router Pick | `abstraction.router/route` | `abstraction.router/routes` | installed |
| job Submit | `abstraction.job/acceptance.submit` | `abstraction.job/acceptance@1` for every kind and `job:<kind>` of the submission; a deny on either wins (JOB-A13) | installed |
| job operator ListAccountWork | `abstraction.job/inventory.read` | `abstraction.job/acceptance@1` | installed |
| job operator CancelOperation, PauseOperation, ResumeOperation | `abstraction.job/acceptance.cancel` | `abstraction.job/acceptance@1` | installed |
| credentials manage, read, apply | `abstraction.credentials/holder.manage`, `holder.read`, `apply` | `account`, `credential:<name>` | installed |
| inference complete, host management, key issue, audit read | `abstraction.inference/complete`, `host.manage`, `key.issue`, `audit.read` | `host:<name>`, `account` | installed |
| asks application Ask | `abstraction.asks/question.ask` | `account` | installed |
| applications Register, Remove | `abstraction.facade/application.manage` | `account` | installed |
| applications Register of the caller's own descriptor | `abstraction.facade/application.register_self` | `account` | installed |
| asks notification posting (registered; the posting service is planned) | `abstraction.asks/notification.post` | `account` | installed |
| applications Announce, Withdraw | `abstraction.facade/application.announce` | `app:<descriptor>` | installed |
| applications Observe | `abstraction.facade/application.read` | `app:<descriptor>` | installed |
| applications Activate | `abstraction.facade/application.activate` | `app:<descriptor>` | installed |
| provider registry changes | `abstraction.facade/provider.manage` | `account` | installed |
| storage inventory source registration | `abstraction.storage/inventory.provide` | `store:<name>` | installed |
| storage Open | `abstraction.storage/content.read` | content digest | library |
| storage Begin, Append, Commit | `abstraction.storage/content.write` | content digest | library |
| generated output publication and read-back (inference INF-S7); one first-use answer writes both for `output:image`, `output:speech` or `output:video`, and the read reaches only the program's own results | `abstraction.storage/content.write` and `content.read`, both | `output:speech`, `output:live`, `output:image`, `output:video` | library |
| request input upload and read-back for the writer's own request (storage STO-W12, inference INF-V4) | `abstraction.storage/content.write` and `content.read`, both | `input:image`, `input:audio` | library |
| storage change Observe, List | `abstraction.storage/content.observe` | `abstraction.storage/changes` | library |
| storage Remove | `abstraction.storage/content.remove` | `store:<name>` | library |

The actions and resources above are today's wire strings.
[CONTRACT.md](CONTRACT.md#reading-this-page) carries the prose-to-wire table
and the release each rename ships in.

Config reads, log writes, a program's own work (cancellation included), its own
questions and its own `Decide` need no rule. A decision the service cannot
obtain, including an unreadable or removed policy file, reaches the caller as
`unavailable` within half a second, with no state changed.

## Installation rules and defaults

When the runtime first composes a capability it writes, for each operator
program (the runtime, `openabstractions`, `openabstractionsw` and
`Abstraction Panel` beside it), a permit rule with why `installation` for each
composed capability, and records each in `rights/defaults-applied`:

- config `user.replace`; logging `history.read`;
- job `acceptance.submit`, `acceptance.cancel` and `inventory.read` on
  `abstraction.job/acceptance@1`;
- model `lookup` on each composed registry;
- router `inventory.read` and `route`; resource `table.read`;
- resource `hold` on `card:0` and on `awake`, and `yield` on each attached
  engine host the runtime can ask to unload;
- credentials `holder.manage` and `holder.read`;
- inference `host.manage`, `key.issue`, `audit.read`, `selection.manage` and
  `selection.manage_for`;
- facade `application.manage` and `provider.manage`.

A rule the person revoked is never written again. Applications hold no rule by
installation.

The installed runtime configures account-wide defaults (RIGHTS-R22). Each
permits every program of the runtime's own account that has no rule of its own
on the target, and each is one switch:

| default | action | resource | after a fresh install |
| --- | --- | --- | --- |
| `register` | `abstraction.facade/application.register_self` | `account` | on |
| `ask` | `abstraction.asks/question.ask` | `account` | on |
| `announce` | `abstraction.facade/application.announce` | every `app:<name>` | on |
| `notify` | `abstraction.asks/notification.post` | `account` | on |
| `download` | `abstraction.job/acceptance.submit` | `job:download` | on |
| `agent-messages` | `abstraction.facade/application.message` between the person's connected agents | `app:<name>` | off |
| `elevated-callers` | every registered action, for a process the person runs as administrator on their own account (RIGHTS-R27) | any | on |

The runtime reads elevation from the caller's token at the named pipe
(identity ID-H3); an admin's ordinary process, another account, SYSTEM and a
remote peer are never covered. A rule made for one program, a Block included,
wins over a default. A script host receives only `elevated-callers`, and a
remote peer receives none. A default writes no rule. The Panel's Permissions
page and `openabstractions rights defaults [--on NAME | --off NAME]` turn each
switch through `operator@1` `ListDefaults` and `SetDefault` (RIGHTS-O13).
`ExplainFor` (RIGHTS-O14) answers which step made a decision for one program
and target.

## How an application gets a rule

A person grants a rule, through `openabstractions rights grant`, the Panel's
Rights and Explore sections, or a first-use question. An application never
grants its own rule.

For job submit, model lookup, inference complete and storage lend, the
runtime asks the person when an application's call first decides
`not_granted`. The question names the program, the action and the resource.
Allow writes an exact permit, Never an exact deny, and Refuse writes no rule
(ASK-R2, RIGHTS-O10). An input profile, or an output profile a job lacks
(`output:image`, `output:video`), admits one paired question whose Allow
writes both content rules in one edit. A job missing several grants is refused
once, naming each.

An assistant answers routine first-use questions about other apps only after
the person enrolls its program in the Panel; sensitive and administrative
questions stay with the person, and script hosts are refused as answerers
(RIGHTS-R16, asks ASK-R5 to R7). The Panel shows each answer under Answered
for you, with Undo.

An authorized operator publishes a custom action's description with
`openabstractions rights register-action --description-file action.json`.
The closed JSON file has `action`, `feature_app` (required `account` and
absolute `program`), `app_label`, `description` and `declared_risk` strings.
Publication grants no rule. Same-account
[Program](https://openabstractions.github.io/reference.html#concept-identity.listener-program-need)
clients read the catalogue through `ListActionDescriptions`. The application
still enforces its action with `Decide` at every disclosure boundary
(RIGHTS-O11/R17/R4).

## Deprecated token service (removed in Train B (expected 0.9.0), W2-01a)

The native token service (`rights`, `keepawake`, `openabstractions serve rights`)
is deprecated and removed in Train B (expected 0.9.0). The product surface is
the decision service above. The token service issues tokens for resource
rights a person has granted; its one right is `awake`, held for the
application by the service, so revoking the right releases the machine the
same second. The resource layer holds the `awake` state as a lease of its
`awake` resource, and this layer keeps `awake` as an alias for that lease's
rule.

| word | meaning |
|---|---|
| **resource right** | one name from a closed vocabulary; the first is `awake`. Absent means no |
| **registration** | the device authorization grant (RFC 8628): an application connects, says its name and the rights it wants, and waits for a person |
| **grant** | a person's act; its subject is the application, designated by its secret |
| **token** | a bearer credential (RFC 6750) scoped to one resource right and one hour |
| **hold** | a resource right in use, kept by the service on the application's behalf |
| **check** | token introspection (RFC 7662) for a resource holder in another process |

```console
go build -o bin/ ./go/cmd/...
bin/asksd
openabstractions serve rights
bin/keepawake encoding a long video
bin/asks pending
bin/asks answer 5a20a0 allow
bin/rights holds
bin/rights revoke keepawake awake
```

`asksd` and `asks` come from the asks repository. Do not start these services
beside the runtime on their default endpoints. The standalone policy lives in
`policy.json` under `os.UserConfigDir()/openabstractions/rights`, or
`-state <dir>`.

- A registration is a question in
  [`asks`](https://github.com/openabstractions/abstraction-asks), carrying what
  the platform proved about who connected (`identity.Bind`). The secret goes
  back over the connection the identity was bound on.
- Every operation binds its caller through `listen.Receive` before it parses the
  request; a caller the kernel cannot identify is refused. A test sends every
  operation with a valid credential and no identity and expects nine refusals.
- The grant's subject is the application, designated by its secret. The
  registering identity is evidence shown to the person once.
- The endpoint admits one user account: the Windows pipe's DACL names it, and
  the Unix socket is mode 0600. The service does not defend one application
  from another running as the same user at the same integrity level.
- `grant` and an answer in `asks` are the person's acts; the policy tool proves
  the person by possessing `admin.secret`, a file only that user can read.
- Refusals carry an optional stable `code` beside the diagnostic `error` text;
  either nonempty field means refusal. Go clients return `*RemoteError`. The
  [code constants](go/errors.go) define the vocabulary.
- A service restart drops every hold; applications see `Lease.Done()` and must
  ask again. Registrations wait five minutes for an answer.

It runs end to end on Windows 11 over a named pipe. The Linux and macOS paths
(`systemd-inhibit`, `caffeinate`) have never run.

## Status

**In development.** The Go module is published as `go/v0.8.0`. The decision
service `abstraction.rights/authorization@1` runs inside the installed runtime
on Windows and macOS. The private decision file writes `rights-decisions@7`
and reads canonical @2 to @6; earlier binaries refuse @7. Its completion IDs
are pruned only when absent from the pinned
[Book](https://openabstractions.github.io/reference.html#concept-asks.book).

Requires Go 1.26 or newer. One layer of
[openabstractions](https://github.com/openabstractions/abstractions).

## Licence

Apache-2.0. See [LICENSE](https://github.com/openabstractions/abstraction-rights/blob/main/LICENSE).

<!-- BEGIN GENERATED PERMISSION DEFINITIONS -->

## Permission definitions

Generated from the existing compiled catalogue. [RIGHTS.json](RIGHTS.json) contains the complete action/profile records, disclosure, lifecycle, first-use behavior, selector support and finite bundles.

This projection lists no action owned by Rights. Its generic seed names actions defined by other layers. Authorization, operator designation and legacy awake admission retain their existing contracts.

<!-- END GENERATED PERMISSION DEFINITIONS -->
