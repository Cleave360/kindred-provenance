# Copilot Project Memory & Notes

## Project: UID-C2PA-Kindred-Ledger

### Purpose
A Python-based CLI and toolkit for stamping, verifying, and tracking digital assets using Kindred and C2PA-like manifests. Supports sidecar manifests, on-asset pointers, and extensible provenance features.

### Key Features
- Stamping assets with verifiable manifests (`phi_stamp.py`)
- Sidecar manifest generation (`*.c2pa`)
- On-asset pointer embedding (PNG metadata, XMP for JPEG)
- Ingredient tracking via JSON files
- Ledger append for asset history
- Extensible for future watermarking and quantum-ready signatures

### Important Files & Directories
- `src/kindred_provenance/phi_stamp.py`: Main CLI for stamping assets
- `manifests/`: Output directory for sidecar manifests
- `ledger.jsonl`: Append-only ledger of stamped assets
- `policy/`, `assertions/`, `keys/`: Config, values, and cryptographic material
- `.gitignore`: Protects secrets and sensitive files

### Current Integrations
- Pillow for PNG metadata
- Cryptography for ES256 signatures
- Ingredient JSON support
- CLI flags for pointer embedding, values, ethics, lineage, etc.

### TODO / Roadmap
- [ ] True in-file C2PA embedding for supported formats
- [ ] Invisible watermarking (Kindred ordinal)
- [ ] Hybrid quantum-ready signatures (ES256 + Dilithium)
- [ ] Enhanced verification and recovery tools
- [ ] Documentation and usage examples

### Notes & Decisions
- Private keys are never committed; public keys are safe to share.
- Manifest and ledger formats are designed for offline verification.
- Pointer embedding must occur before stamping to ensure hash integrity.
- `.gitignore` is regularly reviewed for privacy and IP protection.

### How to Update
- Add new features, decisions, or changes under the relevant sections.
- Use checkboxes for TODOs and roadmap items.
- Document any major architectural or security decisions.
