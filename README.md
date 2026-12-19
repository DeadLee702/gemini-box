# Gemini-Box — Z3 Analysis and Signing Room
> Ed25519 signing utilities and incident triage for Z3 evidence artifacts.
## Role in Z3
| Component | Role |
|-----------|------|
| EVK | Integrity verification |
| Gemini-Box (this repo) | Signing utilities and incident triage |
| Adversarial Compliance Matrix | Compliance and threat determination |
---
## Summary
Gemini-Box provides Ed25519 signing and status-code triage. The current analyzer is not a hardened quarantine or sandbox. The versioned Esperanto v1 schema is in `protocol/esperanto-v1.schema.json`; `analyze --validate-message` checks structure only, while `analyze --verify-message` verifies the message signature and evidence digest using a caller-supplied trusted public key, expected origin, and key ID. Key distribution and lifecycle are not implemented.
---
## Security & Key Management (IMPORTANT)
- Do NOT commit private keys to source control.
- The fixture generator creates a temporary signing key for test artifacts; it is not a production key workflow.
- The verifier reads a raw 32-byte public key encoded as hex from `Z3_PUBKEY_HEX` (legacy `Z12_PUBKEY_HEX` is accepted); its default test key is not a trust root.
- Production key-provider integration, trusted-key mapping, rotation, and revocation are not implemented. Do not use the example public key as a trust root.
---
## Library API (example)
```rust
use gemini_box::{analyze_incident, TriageAnalysis};

let analysis = analyze_incident("test/incident_7f3a.evkp")?;
println!("{}", analysis.to_json()?);
```
TriageAnalysis fields include file_path, status_code, incident_type, confidence, severity, recommended_action, chain_of_custody_valid.
---
## CLI Usage (examples)
```bash
# Create an ephemeral signed fixture for tests (not production key management)
cargo run --release --bin gen_fixtures
# Verify signed bundle
cargo run --release --bin evk job.evk.zip
# Analyze a signed incident bundle
cargo run --release --bin analyze test/incident_7f3a.evkp
# Verify a signed Esperanto message and its evidence bytes
cargo run --release --bin analyze -- --verify-message protocol/examples/analysis.json \
  --evidence protocol/examples/analysis.evidence --origin Gemini-Box \
  --key-id example-gemini-box-key --public-key-hex "$(cat protocol/examples/analysis.pubkey.hex)"
# Run tests
cargo test --release
```
---
## Integration with EVK & ACM
- Workflow:
  - EVK verifies evidence integrity.
  - Gemini-Box analyzes questionable inputs and reports findings through Esperanto.
  - ACM evaluates verified findings and returns a determination.
- For E2E demos, make sure EVK and ACM are configured to find the Gemini public key (via a keystore path or environment variable).
---
## Container & CI notes
- Provide a Dockerfile for building and using Gemini-Box in the demo environment.
- CI should run:
  - cargo fmt/clippy/tests
  - sign/verify integration tests (use test keys stored in CI secrets or generated temporarily)
- Release workflow: build/push container images to GHCR on tags.
---
## Status codes reference (short)
| Code | Incident | Severity | Action |
|------|---------:|---------:|-------:|
| 0x0000 | Clean | LOW | allow |
| 0x0F2E | Handoff Conflict | HIGH | block |
| ... | ... | ... | ... |
(Full table in docs/status-codes.md if present.)
---
## Release & distribution
- Build signed artifacts and Docker images.
- Use tag-based releases (vX.Y.Z) to trigger image builds and signed artifact publishing.
---
## Honesty notes
- Current code provides fixture signing and triage classification, not a production sandbox or key-management service. Production signing needs a protected key provider and verification at each trust boundary.
MIT Licensed (see LICENSE).
