# Cost-Capped Auditing and Epistemic Transparency

Independent oversight fails when verifying an agent's behavior costs more than running the agent in the first place.

In 2025, an open-source evaluation consortium noted that proprietary evaluation traces often omit exact model versions, prompt boundaries, and token-level spend ledgers, leaving external reviewers unable to reproduce a claimed result without paying to re-run the entire benchmark.

Hash-chained append-only audit logs paired with deterministic replay recordings invert that asymmetry: a single paid run produces a cryptographically verifiable trace and replay artifact that any third-party auditor can verify offline at zero marginal cost.

Skeptics correctly observe that replay logs prove only what the recorded model returned on one historical run and cannot substitute for fresh adversarial testing on unseen inputs.

Even with that limit, binding every delivered draft and evidence packet to its exact input SHA-256 hashes and spend ledger turns accountability from a marketing claim into a checkable artifact.
