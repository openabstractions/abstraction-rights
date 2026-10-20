# C++ rights decisions

*For C++ applications.*

Install the runtime first: https://openabstractions.org/adopt.html

`abstraction::rights_client` is supplied by the installed `abstraction_rights`
CMake package. It uses generated Authorization codecs and shared identity IPC.
`rights::Client(endpoint).decide(action, resource)` asks about the receiving
account/program. Only permitted authorizes an enforcement point to proceed.
Evaluated decisions carry a policy revision; failures carry none. The client
validates this relationship before returning.

`Client(endpoint)` uses a fresh five-second budget per call. The constructor
accepting `ipc::Deadline` retains a caller budget, and `with_cancellation(token)`
retains shared cancellation.

The generated `api::AuthorizationClient::decide_for(subject, action, resource)`
serves receiver-designated enforcement points. The receiver must authorize the
immediate peer for every relayed action/resource. Construction and serialized
[Subject](https://openabstractions.github.io/reference.html#concept-rights.subject) fields convey no authority. The enforcer must supply its actual bound
subject. Ordinary applications use Decide. Resource services make their own
policy queries; callers cannot submit a decision as proof of permission.

For resolution use `abstraction::facade_client` (or the optional
`abstraction_facade_rights` package, target `abstraction::facade_rights`) and
header `abstraction/facade/client.hpp`, whose generated
`resolve_rights_authorization` returns `Client`. A trusted relay resolves the
generated `api::AuthorizationService` with `resolve_service` and calls its
`decide_for`. This profile
provides point-in-time decisions; live awake leases and administrative grants
remain separate native integrations. No published release version is claimed.
