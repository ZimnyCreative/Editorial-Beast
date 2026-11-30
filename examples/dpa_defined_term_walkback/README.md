# Defined-Term Walkback Example (`dpa_defined_term_walkback`)

This standalone two-file enterprise AI Data Processing Addendum (DPA) demonstrates **defined-term effective-change propagation** in `frontier diff`.

## What Changed Between `v1_dpa.md` and `v2_dpa.md`

- **Section 1.1 (`"Customer Data"` definition):** Narrowed in `v2_dpa.md` to add `excluding API prompts, model telemetry, and session metadata`.
- **Section 1.2 (`"Security Incident"` definition):** Unchanged between `v1_dpa.md` and `v2_dpa.md` (control case — zero false positives on Section 5).
- **Section 4 (`Model Training Prohibition`):** Remains **100% byte-identical** (`Provider shall never train foundation or fine-tuned models on Customer Data.`), along with Sections 2 and 3. A conventional line diff shows zero edits in Section 4 even though its binding scope silently narrowed.

## Run Locally (`$0.00` Offline)

```bash
python3 -m frontier diff \
  --before examples/dpa_defined_term_walkback/v1_dpa.md \
  --after examples/dpa_defined_term_walkback/v2_dpa.md \
  --strict --json
```

`frontier diff` flags every byte-identical operative clause referencing `"Customer Data"` (including Section 4) with `EFFECTIVE_CHANGE_VIA_DEFINITION` (`severity="high"`), citing both the operative clause lines and the modified definition lines (`L5 -> L5`), and exits non-zero under `--strict`.
