# Security policy

aisec-kit is maintained by Alberto Galán (Neocupsec). Security reports go through GitHub only; there is no public email for them.

## Reporting a vulnerability

Please report it privately through GitHub: **Security → Report a vulnerability** in this
repository. Do not open a public issue. You will get an acknowledgement within 5 working days
and a plan within 15. Credit is given in the release notes unless you prefer otherwise.

Useful in a report: the version or commit, the gate or component, how to reproduce it, and
what an attacker gains (for example, a gate that passes evidence it should block).

## Supported versions

The latest minor release receives security fixes. Pin the kit by commit SHA and update it
when a release says it fixes a vulnerability.

## Scope

In scope: the gate engine, the producers, the reusable workflow, the guards and aisec-guard.
Out of scope: the third-party tools the kit downloads (report those upstream), and findings
that only say a passing gate does not prove a system is secure: it does not, and the kit says so.
