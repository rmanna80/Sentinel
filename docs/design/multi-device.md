# Design: more than one device (Sentinel Command)

Status: **proposal, not built.** Nothing in this document is implemented. The server still listens on this
computer only, and nothing here changes that until every item in "Order of work" is done and tested. It is
written now so the decisions it needs can be made before any code depends on them.

## Why this cannot be a configuration switch

Today's design is safe because of one fact: only programs on this computer can reach the server. Several
protections lean on it.

| Today | Why it is enough today | Why it is not enough over a network |
| --- | --- | --- |
| Agents prove who they are with a bearer token | Only local programs can present it, and local programs can read the credential store anyway | A token is replayable by anyone who sees it once; there is no proof of *which machine* is speaking |
| Plain HTTP on 127.0.0.1 | Traffic never leaves the machine | Everything, including the token and every finding, would cross the network in the clear |
| One user, no roles | The person at the keyboard owns everything | The first second user needs something they cannot do |
| Sign-in throttle is one global counter | One person signs in | One client could lock everyone out (SA-11) |
| The elevated agent reads its server address from the user's profile | The address must be loopback | It would need an administrator-only configuration (AG-06) |

## Decisions needed from the owner

1. **Whose devices?** Only yours (one household, one administrator), or other people's too (a small office, a
   family with separate accounts)? The first needs roles but not tenants. The second needs tenants, and tenant
   isolation has to be designed in from the first table, not added.
2. **Where does the server run?** On one of your computers, a Raspberry Pi, or a rented machine? A rented
   machine means your findings leave your home; that is a privacy decision, not a technical one.
3. **Who may see raw evidence?** Command lines and file paths from another person's computer are sensitive
   even between family members.

## Proposed trust model

- **A private certificate authority**, created on the server at first use. Its key never leaves the server and
  is stored like the audit signing key. There is no dependence on a public authority, because devices are
  enrolled by hand and there is nothing public to prove.
- **Each device gets its own certificate at enrolment.** The agent creates its key locally (it never
  travels), sends a signing request with the one-time enrolment code, and receives a certificate naming its
  device id. Certificates are short-lived (30 days) and renewed automatically; a revoked device simply is not
  renewed and is also placed on a revocation list the server checks on every connection.
- **Mutual TLS on a separate listener** for agents. The browser listener keeps cookie sessions; agents never
  use it. The server maps the certificate to the device id itself, so a compromised agent cannot claim to be
  another device by changing a field in a request.
- **The agent pins the authority** it enrolled with. A different certificate for the same address is a
  failure, never a prompt.
- **Roles:** owner (everything, including users and devices), analyst (read, triage, start scans), viewer
  (read only, evidence hidden). Enforced in one place (the dependency that authorises a request), with a test
  per route that a lower role is refused: the existing per-route authentication tests are the model.

## Storage

SQLite stays the default for one machine. For several devices the first limits are write batching (DA-09)
and retention of the large tables (DA-10), not the engine; both are cheaper to fix than a migration.
PostgreSQL becomes an *option* (the code already goes through SQLAlchemy and Alembic) once someone has a
deployment that needs it, with the test suite run against both.

## Order of work

Each step ships alone and leaves the product working as it does today.

1. Roles and a second user, still on loopback. Tests: every route refuses a role without the right.
2. Per-client sign-in throttling (SA-11); pagination and caps on every list (SA-13).
3. The certificate authority, enrolment by signing request, renewal and revocation, as a library with tests,
   used by nothing.
4. The agent listener with mutual TLS, bound to loopback, exercised by the existing end-to-end tests.
5. An administrator-only agent configuration on Windows and Linux (AG-06).
6. Only then: a setting to listen on another address, with a first-run page that states what changes.
7. A written test plan executed from a second machine: wrong certificate, expired certificate, revoked device,
   replayed request, one device asking for another's jobs.

## What this design does not do

It does not make the server safe to expose to the internet; it is for a home or office network or a private
overlay network. It does not hide data from the server's administrator. It does not protect against code
running as the user on an enrolled device, which can use that device's key.
