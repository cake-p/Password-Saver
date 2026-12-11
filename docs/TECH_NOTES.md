# Technical Notes
## Verified gaps and follow-up
- No linter, lint configuration, dependency manifest, or CI workflow exists in the repository. TODO: choose and verify a linter and configure CI to run lint, tests, and the PyInstaller build on every push and pull request. Deploy only after that pipeline passes. Do not invent a lint command or claim the pipeline is active.
- The application uses `msvcrt` and Windows ACL APIs; the interactive CLI and ACL behavior require Windows. The key ACL test is explicitly skipped outside Windows.
- `src/lib.py` contains legacy procedural console actions and mixes terminal interaction with persistence and record behavior. Refactor only when a specific change requires it; preserve the console interface and storage compatibility.
- `src/lib.py` presents date editing as unavailable in the menu. This is existing, user-visible legacy behavior; do not imply the feature works.
- Legacy CBC does not authenticate its original data. A valid `data.integrity` sidecar can detect changes made after that sidecar was created, but cannot prove the vault was not modified before then. When the sidecar is absent, migration proceeds only after a distinct explicit user confirmation; successfully decrypting CBC data does not establish authenticity. The migration immediately rewrites the vault in authenticated AES-GCM format, but cannot restore lost provenance.

## Security and data handling
- Protect `data.key`; it provides access to the encrypted vault and takes precedence over password input.
- Never log or include passwords, keys, or decrypted vault content in fixtures. Preserve authenticated AES-GCM, unique random salt/nonce generation, and atomic vault writes.
- No additional critical vulnerability was established during this documentation task. Reassess security when changing cryptography, key handling, file permissions, or migration.
