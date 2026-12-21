# Documentation

| Document | Read it for |
| --- | --- |
| [Architecture](Architecture.md) | Modules, layers, data flow, and the concurrency model |
| [Design decisions](DesignDecisions.md) | Why the package is built this way (in-house JOSE, trust model, SHC2 isolation, …) |
| [Security model](Security.md) | Threats mitigated, app responsibilities, defaults, and limits |
| [SHC2](SHC2.md) | The experimental post-quantum module: wire format, API, and how to update the pin |
| [Testing](Testing.md) | Running tests, fixtures, interop vectors, conventions |

Usage examples are in the top-level [README](../README.md). The project files [CONTRIBUTING](../CONTRIBUTING.md), [SECURITY](../SECURITY.md), and [CHANGELOG](../CHANGELOG.md) are also at the top level.

## Specifications

- [HL7 SMART Health Cards and Links IG v1.0.0](https://hl7.org/fhir/uv/smart-health-cards-and-links/)
  - [Cards](https://hl7.org/fhir/uv/smart-health-cards-and-links/cards-specification.html)
  - [Links](https://hl7.org/fhir/uv/smart-health-cards-and-links/links-specification.html)
- [RFC 7515 JWS](https://www.rfc-editor.org/rfc/rfc7515), [RFC 7516 JWE](https://www.rfc-editor.org/rfc/rfc7516), [RFC 7517 JWK](https://www.rfc-editor.org/rfc/rfc7517), [RFC 7638 JWK Thumbprint](https://www.rfc-editor.org/rfc/rfc7638)
- [RFC 9964 ML-DSA in JOSE (AKP keys)](https://www.rfc-editor.org/rfc/rfc9964), [FIPS 204 ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [VCI Directory](https://github.com/the-commons-project/vci-directory)
- [jmandel/shc2-poc](https://github.com/jmandel/shc2-poc)
