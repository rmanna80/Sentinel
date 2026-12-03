# Security policy

Sentinel is a security tool, so a weakness in Sentinel itself is treated as the most serious kind of bug.

## Reporting a vulnerability

Please report it privately, not in a public issue.

1. Open the repository's **Security** tab and choose **Report a vulnerability** (GitHub private vulnerability
   reporting). This keeps the report between you and the maintainer until a fix is ready.
2. Include what you found, the version or commit, how to reproduce it, and what an attacker gains.

You should get an acknowledgement within a week. This is a one-maintainer project: there is no bug bounty and
no guaranteed fix time, but confirmed reports are fixed before unrelated work continues, and the fix is
credited to you in the changelog unless you ask otherwise.

## What counts

Anything that breaks a promise in [docs/security-model.md](docs/security-model.md) or
[THREAT_MODEL.md](THREAT_MODEL.md), for example:

- making the agent run a command, read a file or scan a target it should refuse;
- reaching the API from another website, another machine, or without a valid session or device token;
- one device's token reading or changing another device's data;
- getting the AI assistant to act on text inside collected evidence, or to present an invented record as real;
- changing the audit log without `verify-audit` noticing (beyond the limits that document already states);
- data leaving the machine while the integration that would send it is switched off.

## What does not

- Findings that require an attacker who already runs code as the signed-in user or as an administrator. They
  can read the database and the credential store directly; Sentinel does not claim to stop them.
- Missing detections. Those are welcome as ordinary issues (see the detection request template), with the
  behaviour and, if possible, a recorded event stream.
- Vulnerabilities in a dependency with no path to exploit them through Sentinel. CI already fails on known
  vulnerable pins; report the upstream issue upstream.

## Supported versions

Only the latest release and the `main` branch receive fixes.

## Verifying a download

Releases are built by this repository's release workflow and carry a signed build-provenance attestation.
[docs/operations.md](docs/operations.md#releases) shows how to verify the checksum and the attestation
before installing.
