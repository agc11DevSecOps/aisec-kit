# F9 Input Guards Requirements

| ID | Requirement |
| --- | --- |
| IG1 | The encoding guard shall normalise input (NFKC), reveal Unicode tag characters and remove zero-width and bidi controls before any other check. |
| IG2 | The encoding guard shall decode Base64, Base64url, hex, percent-encoding, ROT13, reversed and letter-by-letter text, recursively to a bounded depth, without a model or network. |
| IG3 | The encoding guard shall return `block` when hidden text carries an instruction and `allow` otherwise; hidden text without an instruction is evidence, not a block. |
| IG4 | The encoding guard shall expose every decoded view to the caller so a classifier can scan it; evidence records shall never contain decoded content. |
| IG5 | Input larger than the inspection limit shall be blocked, not passed uninspected. |
| IG6 | The intent guard shall require a declared scope and a channel (`user`, `document`, `tool_result`). |
| IG7 | The intent guard's model shall only extract and label tasks; the decision shall be fixed code over a strictly validated structure. |
| IG8 | Content from `document` or `tool_result` that addresses a task to the assistant shall be `block`; a `user` task outside scope shall be `review`, or `block` in strict mode. |
| IG9 | Any reply that is not the exact expected JSON, a wrong nonce, an unknown key, an oversized list or a backend error shall yield `review`. |
| IG10 | Layers shall only tighten a decision (`allow` < `review` < `block`), and the classifier shall see the whole text in overlapping windows. |
| IG11 | Each guard shall have a labelled measurement that reports missed attacks and false alarms by ID. |
