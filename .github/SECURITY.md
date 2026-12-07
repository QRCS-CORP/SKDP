# Security Policy — SKDP Public Research and Evaluation

## Scope and supported versions

SKDP is the public symmetric key distribution protocol proof of concept,
licensed for non-commercial research and evaluation under [QRCS-PREL](../License.txt).
It is not a certified, supported production deployment. QRCS prioritizes
security reports about the current published evaluation revision of the
native library and regression tests.

| Scope | Security reporting status |
|---|---|
| Current published SKDP evaluation revision (r04/r05/r06) | Accepted and prioritized |
| Superseded revisions and obsolete wire profiles | Not actively maintained; reproduce on the current revision where possible |
| Private SKDP Extended (r07/r08/r09) | Report directly to QRCS; separate private SDK and contractual support terms |

The profile identifiers specify wire compatibility, not product release
versions or guarantees of long-term support. The latest public source is
not automatically suitable for production.

## Reporting a vulnerability

Report suspected vulnerabilities **privately** to
[contact@qrcscorp.ca](mailto:contact@qrcscorp.ca?subject=SKDP%20security%20report).
Do not file a public GitHub issue or pull request containing vulnerability
details. If sensitive attachments are necessary, ask QRCS for an approved
secure transfer method first.

Include, when available:

- Affected release/commit, exact wire profile, platform/architecture, compiler
  and matching QSC revision/configuration.
- A clear description, security impact and affected trust or threat model.
- Minimal reproducible steps using disposable synthetic credentials and local
  test fixtures; relevant sanitized diagnostics, test cases or suggested fixes.
- Your preferred private contact and any coordinated disclosure constraints.

Do not send real keys, credentials, private inventories, customer information
or operational logs. Do not exploit affected third-party systems or test
outside environments you are authorized to assess.

## Triage and coordinated disclosure

QRCS aims to acknowledge reports within 72 hours and, where feasible,
to provide a patch or mitigation within seven days, depending on severity
and complexity. These are targets, not guaranteed maintenance or service
levels.

1. QRCS acknowledges the report and confirms its scope privately.
2. QRCS evaluates impact, reproduces the issue and develops and tests a
   remediation or mitigation where appropriate.
3. QRCS coordinates release timing, advisory details and any appropriate
   dependency notification with the reporter.
4. Publish vulnerability details only after coordinated disclosure.
   Acknowledgment of the reporter is optional and with their consent.

For QSC-specific issues, identify the matching dependency and its revision;
coordinate any dependency disclosure with QRCS.

## Engineering and assurance

QRCS applies its universal software engineering and coding standard,
including MISRA-adjacent practices, documentation, review, testing and
appropriate analysis. The public project includes native regression tests,
a Build workflow, CodeQL analysis and an external CodeFactor integration.
These measures do not establish absence of vulnerabilities, constant-time
behavior across all platforms, MISRA conformance certification, FIPS 140-3
validation or production readiness.

The public wire profiles retain legacy unauthenticated control frames.
Fresh directional session keys do not establish forward secrecy against
subsequent compromise of long-term derivation credentials. Report deviations
from the documented threat model or authentication contract as security
findings.

Read the [technical specification](https://qrcscorp.ca/documents/specification/skdp_specification.pdf)
and [formal analysis](https://qrcscorp.ca/documents/analysis/skdp_formal.pdf)
for the protocol security assumptions. Commercial SDK integration and support
inquiries go to [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca).

Thank you for helping QRCS improve SKDP.
