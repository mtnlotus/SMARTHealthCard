# Security policy

This package verifies signed health credentials, so we take reports seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub's [private vulnerability reporting](https://github.com/mtnlotus/SMARTHealthCard/security/advisories/new) instead.

Please include:
- the affected version or commit;
- a description of the problem;
- a minimal reproduction, using spec examples or disposable keys. Never send real health data.

We aim to acknowledge reports within 5 business days.

## Scope

Examples of in-scope issues:
- signature, trust, or revocation bypass;
- algorithm confusion;
- parsing crashes or unbounded resource use from untrusted input;
- SHL key or passcode leakage;
- SHC2 binding or evidence-rollback bypass.

The `SHC2` product is experimental, but reports against it are still welcome.

See [doc/Security.md](doc/Security.md) for the threat model and the responsibilities left to apps.

## Supported versions

Security fixes are made on the latest release and on `main`.
