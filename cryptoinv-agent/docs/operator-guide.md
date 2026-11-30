# Operator Guide

1. **Scope Approval:** Define `allowed_cidrs` and `allowed_domains` in `agent.yaml`, and add `authorisation_ref` + `exclusions` in `targets.yaml`. Exclusions always win.
2. **Dry Run:** Run `cryptoinv scan --targets targets.yaml --config agent.yaml --dry-run` to inspect resolved targets and exact tool argument lists before sending any probe.
3. **Run Scan:** Execute `cryptoinv scan --targets targets.yaml --profile full --config agent.yaml`.
4. **Read Coverage:** Inspect `runs/RUN-<date>-<seq>/context/coverage.json` to review `completed`, `not_live`, `out_of_scope`, `unsupported`, and `failed` checks.
5. **Deliver Results:** Configured `file` and `api` sinks run automatically after bundle checksums are written; failed API deliveries are persisted in `dead_letter_dir`.
