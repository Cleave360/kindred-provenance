# CoPilot Project Memory & Notes (Public Repo Build)

## Recent Changes & Decisions
- Plan to split the project into public and private repos for security and usability:
  - **kindred-provenance** (public): Installable CLI package (phi-stamp, phi-verify, stamp-batch). No private keys or local ledger history.
  - **Ledger-UID** (private): Contains keys, local ledger.jsonl, house policy.
  - **kindred-provenance-kit** (public): Curated sample artifacts, .c2pa files, sanitized public ledger.
- Scaffold instructions and drop-in files for public CLI repo provided.
- Package config and code refactor to support workspace root via --root or KINDRED_ROOT env.
- Console scripts for CLI entry points (pyproject.toml).
- Smoke tests and CI setup for public repo.
- Guidance for publishing and usage.

## TODO List
- [ ] Create new public repo: kindred-provenance
- [ ] Scaffold directories and files as outlined (src/, tests/, .github/workflows, etc.)
- [ ] Refactor CLI code to support --root and package structure
- [ ] Add console script entry points for phi-stamp, phi-verify, stamp-batch
- [ ] Add smoke tests and CI workflow
- [ ] Publish to GitHub and optionally PyPI
- [ ] Keep kindred-provenance-kit public and simple, with sample artifacts and public ledger
- [ ] Add GitHub Action to verify sidecars on PRs in kindred-provenance-kit
- [ ] Emit diffs for phi_stamp.py and kindred_ledger_verify.py to add --root support

## Notes
- Private keys and ledger remain in the private repo for security.
- Public CLI repo will be installable and usable by anyone, with no sensitive data.
- All major architectural and security decisions are documented here for future reference.
- This file is separate from the original PROJECT_MEMORY.md and is intended for tracking public repo build and migration tasks.

---

Update this file as you make progress on the public repo build, refactor, and migration tasks.
