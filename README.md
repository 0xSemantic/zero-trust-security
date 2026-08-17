# SentinelZT - Design and Implementation of a Zero Trust Security Module

SentinelZT is a defensive, educational Zero Trust access-control module. It evaluates every resource request using identity, role, device posture, live network context, resource sensitivity and MFA assurance-then explicitly allows, denies or demands step-up verification.

The implementation follows the logical Policy Engine, Policy Administrator and Policy Enforcement Point model described by NIST SP 800-207. It does not equate an internal network with trust.

## Product capabilities

- Public product landing page that explains Zero Trust in plain language before authentication
- Visual four-stage journey, live policy metrics, recent decisions and clearly separated demo paths
- Guided in-app checklist that always identifies the user's next step
- Password-hashed employee and security-administrator identities
- Employee identity requests with validated passwords and mandatory administrator approval
- Multi-organisation trust boundaries with tenant-specific users and resources
- Administrator-controlled role assignment and identity lifecycle
- Protected-resource creation with editable access policies
- Per-resource requirements for eligible roles, managed/compliant devices, fresh MFA, allowed networks and maximum risk
- End-to-end device enrolment with managed/BYOD state and posture questionnaire
- Deny-by-default, least-privilege resource policies
- Managed-device inventory with compliance and risk posture
- Explainable `ALLOW`, `STEP_UP` and `DENY` decisions
- Dynamic risk scoring for unmanaged/non-compliant devices, public or anomalous networks and restricted data
- Step-up MFA demonstration before sensitive sessions are created
- Narrow resource-specific access sessions rather than broad network admission
- Continuous re-evaluation and automatic session termination after endpoint quarantine
- Security Operations workspace for posture, decisions and sessions
- User-owned session inventory and self-service session revocation
- Administrator identity enable/disable lifecycle with automatic session termination
- SHA-256 hash-chained decision ledger with verification status
- Seeded users, devices, resources and evidence so the first screen is operational
- Responsive dark security-operations interface

## Architecture

```text
Identity provider ─┐
Device posture ────┤
Network context ───┼─→ Policy Engine → Policy Administrator → Policy Enforcement Point → Resource zone
Resource policy ───┤          │                    │                    │
Threat/risk input ─┘          └──── decision evidence + continuous re-evaluation ────────┘
```

The policy engine in `core.py` is deterministic and independently testable. It rejects disabled identities and unauthorized roles immediately, treats restricted data more strictly, and never creates an access session for `DENY` or unresolved `STEP_UP` outcomes.

## Run

### Windows

Double-click `start.bat` or run it from Command Prompt.

### Linux/macOS

```bash
chmod +x start.sh
./start.sh
```

The launcher creates `.venv`, installs the exact dependencies and starts the application at `http://127.0.0.1:5000`.

## Demo identities

| Workspace | Email | Password |
|---|---|---|
| Employee decision center | `ada@sentinel.test` | `demo1234` |
| Security Operations | `admin@sentinel.test` | `admin1234` |

The teaching-only MFA code is `246810`. A production system must replace this with phishing-resistant WebAuthn/passkeys or hardware-backed credentials.

New users can select **Request identity** from the sign-in page. Requests begin disabled until Security Operations assigns the organisation and role and approves them. The demonstration organisation-enrolment code is `TRUST-2026`; omitting it intentionally models a personally owned device with a higher risk score.

## Suggested demonstration

1. Sign in as Security Operations and create an organisation trust boundary.
2. Submit a new employee identity request, then approve it as the administrator and assign its organisation/role.
3. As administrator, create protected organisational data and define its roles, device, MFA, network and risk policy.
4. As the user, enrol a managed or BYOD device and request the protected resource; observe `ALLOW`, `STEP_UP` or `DENY` from the authored policy.
5. Manage the issued session while Security Operations can disable the identity, quarantine its device, inspect evidence and continuously re-evaluate access.

## Test

```bash
.venv/bin/python selftest.py
```

On Windows use `.venv\Scripts\python selftest.py`. The isolated suite verifies organisation creation, pending identity approval, role assignment, protected-resource and policy authoring, device onboarding, MFA, session enforcement/revocation, quarantine and hash-chain integrity.

## Configuration

- `SECRET_KEY`: required strong random Flask session secret in deployment
- `ZT_DATABASE`: optional SQLite path override

## Security scope and limitations

This is a serious teaching implementation of Zero Trust decision logic, not a production identity proxy or VPN. Users, devices, network signals and resources are simulated locally. The hash chain makes later modification detectable within the available sequence, but a production evidence system also needs externally anchored signatures or write-once storage to detect truncation.

Production work requires organizational identity federation, WebAuthn, certificate-bound device identity, real EDR/MDM posture, signed telemetry, policy-as-code lifecycle, service identities, TLS/mTLS, secrets management, CSRF and rate-limit protections, database-grade concurrency, immutable SIEM export, high availability, privacy controls and independent security assessment.

## Standards references

- [NIST SP 800-207 - Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
- [CISA Zero Trust Maturity Model 2.0](https://www.cisa.gov/resources-tools/resources/zero-trust-maturity-model)
