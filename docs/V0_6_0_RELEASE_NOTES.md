# AAuth Ruby SDK v0.6.0

An opt-in **Person Identity Access** profile for AAuth draft 00. An Agent
uses its Agent Token for signed requests to a trusted Person Server. It
then uses the returned Person Token, bound to its signing key and a
single Resource, to sign HTTPS GET or JSON POST requests to that Resource.

- The Resource receives only the verified PS issuer and directed subject
  (and body bytes after successful JSON POST admission). Host policy, not
  the SDK, grants or denies an application operation.
- The Agent API builds signed, immutable request snapshots, handles
  supported deferred interaction and same-origin polling, and scopes
  opaque credentials to the configured Resource and immutable Agent.
  Applications own transport, persistence, and user interaction.
- Existing Agent Identity and Resource-Managed APIs remain unchanged; no
  Rails or new runtime dependency in SDK core.
- A local TLS Rails member-benefit example and independent Sidecat Go
  crossover verify the narrow profile. See the integration guide for
  the exact evidence and boundary between local, Docker and external checks.

No claim of a production PS, legal identity, hosted Person Token
interoperability, PS Authorization, federation, broad algorithm support,
or purchase/payment authorization.
