# Engineering instructions

- Read README.md and the applicable issue before editing. Work on a scoped branch, preserve existing work, and avoid unrelated refactoring. Obtain owner approval for material scope changes, security exceptions, merges, and releases.
- Prefer simple, maintainable, typed Python and established libraries. Follow PEP 8, PEP 257, and applicable NIST SP 800-218 secure development practices. Apply KISS, YAGNI, separation of concerns, and proportionate abstraction.
- Verify standards, dependency APIs, and provider capabilities against authoritative documentation before implementing them. Record source versions and material assumptions.
- Never implement custom cryptographic primitives, use production private keys, expose secrets, execute or modify input artifacts, or silently downgrade cryptographic algorithms, modes, contexts, or providers. Keep assessment offline. Use explicit provider selection and avoid shell interpretation.
- Validate untrusted data and paths, bound resource consumption, clean up temporary files, protect reports, and fail closed when mandatory evidence is missing. Use synthetic fixtures, pinned dependencies and actions, and least-privilege CI.
- Run applicable formatting, lint, type, schema, security, and test checks. Cover changed behavior and negative cases. Never weaken a control or test to pass a check.
- Maintain documentation that describes verified product behavior. Record actual test commands and results, limitations, and unresolved findings. Review the complete diff and rerun affected checks after corrections.
