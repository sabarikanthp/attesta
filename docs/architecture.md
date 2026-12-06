# Architecture

```
Security Hub -> Collect -> Triage (model) -> Fix (model) -> Approval gate -> Deliver -> Evidence (model) -> Report (S3)
```

A Step Functions Standard workflow of Lambda tasks. Only triage, fix and evidence call Bedrock; everything else is plain Python.

| Step | Purpose |
|---|---|
| Collect | Normalizes Security Hub (ASFF) findings and classifies each against Terraform state. |
| Triage | Ranks findings; ids the model invents are dropped. |
| Fix | Proposes manual, script and Terraform fixes. Scripts must pass a strict validator; Terraform changes are kept only if `validate` and `plan` succeed. |
| Approval | The workflow waits on a task token. Rejection or timeout skips delivery and writes a report saying so. |
| Deliver | Terraform mode opens a pull request. Manual and script modes go into the report. Nothing is executed. |
| Evidence | Drafts narratives for known control ids only, each citing an existing finding. |
| Report | Markdown plus an HTML dashboard, with model id, token counts and classification confidence. |

Limits: unmanaged-resource detection is partial and depends on what the account records. Every run is bounded by `max_tokens` and `max_steps`. Terraform state values are never sent to a model or stored; only addresses and ids are kept.

The analysis role is read-only except for report uploads and approval notifications.
