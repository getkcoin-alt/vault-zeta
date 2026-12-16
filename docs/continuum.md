# VZ Continuum: learning from an outcome

A task can finish successfully and still produce a bad result. Continuum records the later observation separately. For example, an import job finished, but the owner’s row-count comparison showed a missing first row. When a later agent recalls that import procedure, its context pack carries the failure, the comparison report and a reason to review the procedure before reuse.

## Record one observation

1. Save or retrieve the exact memory version that informed the decision. In the owner profile, call `mission_checkpoint` with the decision text and optional `decision_memory_ids`. Supply one ID or `null` per decision in the same order. Keep the returned `event_seq`. This binding survives later checkpoints.
2. Execute the task using the current session’s authority. Record its status and result through `task_update`. Use `event_list` to identify the subsequent `task_completed` or `task_failed` event in the same mission. A terminal task event alone creates no learning record.
3. After checking the consequences, call `mission_record_outcome` from the owner profile. Select the exact memory, decision and action, and supply a source and an observation suitable for everyone with access to the named memory scope. Choose `succeeded`, `failed` or `inconclusive`. The following arguments illustrate a completed job whose data check failed.

```json
{
  "mission_id": "sample-import",
  "checkpoint_seq": 12,
  "decision_index": 0,
  "action_seq": 15,
  "scope": "project/cedar",
  "memory_id": "<the cited memory version ID>",
  "result": "failed",
  "observation": "The direct import dropped the first row. Header validation caught it in replay.",
  "source": "reports/cedar-row-comparison.csv",
  "request_id": "cedar-review-001"
}
```

4. A later agent calls the existing `context_pack` for the procedure in its authorized scope. Each reported result carries a count and the most recently appended example of that result, including its observation, source, recording time, basis attribution and evidence ID. When space is tight the pack can return counts with `outcome_examples_omitted`. If even the summary cannot fit, the record contributes to `omitted_for_budget`.

## Decide what the evidence changes

| Observations on this version | Handoff |
| --- | --- |
| Successes only | Check whether the observed conditions apply to the next use. |
| Any failure or inconclusive report, with no mixture of success and failure | Review the evidence before reuse. |
| Both success and failure | Reconcile the conditions. Both kinds of evidence remain visible even after a newer report. |
| No reports | The existing recall behavior applies. |

The owner can turn an observation into a lasting procedure with `memory_update`, citing the evidence ID in its source or reason. For competing memories under the same fact key, use `memory_conflict_detect` and explicitly reconcile them with `memory_consolidate`. The historical version retains its evidence. A replacement starts with its own outcome history. When the underlying memory already has a keyed conflict, the pack withholds its claim and outcome text under the existing conflict rule.

## Provenance and boundaries

The mission journal holds the decision index and text, checkpoint revision, terminal event type and task ID, exact memory ID, and the owner’s assessment. A digest pins the memory content, source and source fingerprint. Stable hashes link the original checkpoint and task event even when bundle import assigns different local sequences. Use `event_list` and match its `event_sha256` fields to inspect the originals. A bundle restore checks the cited memory, parent events and their order, and rolls back if the chain cannot be reconstructed. These hashes provide consistency checks within the vault’s trust boundary. They are not signatures. Identical observations on the same evidence have one stable ID, including across different retry keys.

Checkpoints without a pinned memory still work. A later owner attribution is explicitly labelled `retrospective_owner`. When the checkpoint names a memory, the server rejects an attempt to attach the result to another version. The owner chooses which later task is relevant. These links capture reported experience, and the report counts describe observations rather than independent trials or probabilities of success. The evidence source is a reference supplied by the owner and is not fetched or authenticated by Vault Zeta.

The scoped handoff includes only the published observation fields, counts and guidance. Mission identifiers, decision text and raw task results stay on the existing mission interfaces. The owner profile can publish reports; scoped agents consume them using their existing grants. Possession of an owner credential identifies the authorized profile, not an individual human. No observation changes a grant, executes a task, or rewrites a memory’s confidence or verification flag. The implementation uses the existing journal, SQLite transactions and write receipts, with one partial index for recall.

## Decision check

Run `uv run --frozen --extra dev python examples/decision_eval.py --continuum --url "$MODEL_URL" --model "$MODEL"`, or use the existing `--runner` option for a local model. The fixture creates its own disposable vault, records real checkpoints and task events, and asks each question in a fresh session. Both conditions contain the same memories and mission history. Only the second contains the later owner observations. For all four scenarios, the control packs were byte-for-byte identical to those produced by the parent revision `ab777c5` on the same database. Four synthetic scenarios cover success, failure after task completion, mixed evidence, and an inconclusive measurement. Each is asked with three answer orderings. The outcome-report scorer reuses the [original evaluation](decision-evaluation.md).

December 16, 2026, on the fixed-time fixture: Llama 3.2 3B Instruct (Q4_K_M, llama.cpp build 13269, temperature zero, seed 17) chose correctly **5/12 before** and **7/12 after**. Wrong actions fell from five to three. It made the supported choice for the failed approach in two of three orderings before and all three after; for mixed evidence the score rose from one to two. Success and inconclusive cases each stayed at one of three. The Apple on-device model service returned an availability error on all 24 attempts in the final comparison, so it has no score. The [per-decision results](continuum-decisions.csv) distinguish unavailable runs from incorrect decisions. Four scenarios with rotated answers give a regression check, not an estimate of production effectiveness.
