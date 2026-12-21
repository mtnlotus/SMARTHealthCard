# Contributing

Thanks for your interest! Issues and pull requests are welcome.

## Before you start

- For anything larger than a bug fix, open an issue first so we can agree on the approach.
- **Do not report security vulnerabilities in public issues.** See [SECURITY.md](SECURITY.md).
- **Never include real health data**, real SHL links, or real private keys in issues, tests, or fixtures. Use the spec examples or generate disposable keys.

## Development

- Xcode 26+ (Swift 6.2), macOS 26+.
- Read [doc/Architecture.md](doc/Architecture.md) and [doc/DesignDecisions.md](doc/DesignDecisions.md).
- Run the tests (see [doc/Testing.md](doc/Testing.md)):
  ```sh
  DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test
  ```

## Pull requests

- Keep changes focused. Separate refactors from behavior changes.
- Add tests: a passing case **and** a refusal case for every new policy check.
- Use the existing style: tabs, Swift 6 strict concurrency, typed throws, `Sendable` value types, and doc comments on public API.
- Don't add third-party dependencies without discussing it first (see design decision D1).
- Update `CHANGELOG.md` under *Unreleased*, and update `doc/` if behavior or architecture changes.
- Changes to `Sources/SHC2` must keep all vectors passing at the pinned commit. If you re-pin, follow the steps in [doc/SHC2.md](doc/SHC2.md#updating-the-pin).
