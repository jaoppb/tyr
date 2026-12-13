# Security policy

## Status

`tyr` is pre-1.0 software. It has had no security audit. Only the latest release is supported;
fixes are not backported to older releases.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub private vulnerability reporting: open the
**Security** tab of this repository and choose **Report a vulnerability**.

Please do not open a public issue, pull request or discussion for a vulnerability, and do not
include real credentials, tokens or vault data in a report. Use synthetic data to demonstrate
the problem.

No response time is promised.

## What is and is not defended

The [threat model](docs/architecture/threat-model.md) states which attackers `tyr` defends
against and which protections exist in each release. In particular, a process running as the
same user as `tyr` is out of scope: it is not a defended attacker, and a report that depends on
one is not treated as a vulnerability.
