# G2 SAST rules

Rules for Opengrep (Semgrep rule format), pinned in the repository: nothing is
downloaded at scan time. The `sast-opengrep` step passes this folder as
`--config {sast_rules}`.

| Folder | Source | License |
| --- | --- | --- |
| `aisec/` | Written for this kit: LLM output, model loading, agent tools, prompts | Same as the kit |
| `gitlab/` | [GitLab sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules), copied by `tools/vendor_sast_rules.py` | MIT; LGPL and "Commons Clause" files left out |

Every rule in `aisec/` has `ruleid:` and `ok:` cases in `tests/fixtures/sast/ai_cases.py`;
`tests/test_sast_rules.py` runs them. `gitlab/SOURCE.json` records the commit and the
SHA-256 of every file, and the same test fails if a vendored file is edited by hand.
To update the GitLab rules, review the new commit, check it out in a clean clone and
run the vendor script again; the diff is the review.
