# F9 Optional Deep Reviews Requirements

| ID | Requirement |
| --- | --- |
| DR1 | AI threat modelling and AI pentesting shall be opt-in and shall not run on every pipeline execution. |
| DR2 | A review shall be due only when it has no record, its declared input files changed, or its record is older than its allowed age. |
| DR3 | The freshness check shall be deterministic: file hashes, dates and the committed record; no model and no network. |
| DR4 | The review output is model-derived and shall never gate by itself. The release gate shall check only that a named person reviewed it for the current inputs, recently, with no high-severity finding left open. |
| DR5 | Changes to files outside a review's declared inputs shall not trigger it. |
| DR6 | An agentic pentest shall run only against a disposable staging target with synthetic data, with a recorded model, budget and timeout (Fase 4c: 21.7M input tokens on one target). |
