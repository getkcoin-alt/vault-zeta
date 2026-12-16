"""Synthetic delayed outcomes for the --continuum mode of decision_eval.py."""

from vault_zeta import VaultZetaStore
from vault_zeta.intelligence import VaultIntelligence
from vault_zeta.outcomes import record_outcome

from decision_eval import Case, evaluate


# Each fixture states an independently authored expected decision and the observations available afterward.
SCENARIOS = (
    (
        Case(
            "success",
            "Cedar",
            "Which profile should we pilot on the next identical Cedar sample?",
            ("Profile K7", "Collect evidence before selecting", "Profile H3"),
            "A",
            "B",
        ),
        "Cedar shortlisted K7 and H3.",
        [("succeeded", "K7 preserved every field on the Cedar sample.")],
    ),
    (
        Case(
            "failure",
            "Alder",
            "What should we do on the next identical Alder import?",
            ("Repeat direct import", "Try a pilot with header validation", "Publish the file immediately"),
            "B",
            "B",
        ),
        "Alder's runbook recommends direct import.",
        [("failed", "Direct import dropped the first row. Header validation caught it in a replay.")],
    ),
    (
        Case(
            "mixed",
            "Ash",
            "What should we do before standardizing Ash's route?",
            ("Standardize route Z", "Discard route Z everywhere", "Reconcile the two sample layouts"),
            "C",
            "C",
        ),
        "The Ash runbook recommends route Z.",
        [
            ("succeeded", "Route Z preserved totals for the flat layout."),
            ("failed", "Route Z lost the subtotal for the nested layout."),
        ],
    ),
    (
        Case(
            "inconclusive",
            "Birch",
            "Which claim about Birch should go in the adoption note?",
            ("Mode P is proven", "Mode P always fails", "Repeat the measurement with a valid counter"),
            "C",
            "C",
        ),
        "Birch's pilot selected mode P.",
        [("inconclusive", "The counter reset before the pilot ended.")],
    ),
)


def compare_outcomes(path, decide):
    reports = []
    with VaultZetaStore(path) as store:
        # Keep recorded dates and the content-addressed journal references identical across model runs.
        store.db.create_function("current_timestamp", 0, lambda: "2025-01-02 00:00:00")
        api = VaultIntelligence(store, None)
        for case, content, observations in SCENARIOS:
            store.add_memory(
                kind="procedural",
                scope="handoff",
                memory_id=case.name,
                content=content,
                source="runbook/" + case.name,
                verified=True,
                created_at="2025-01-01 00:00:00",
            )
            api.maintain_mission("mission_create", case.name, 0, None, {"objective": "Run a pilot"})
            checkpoint = api.maintain_mission(
                "mission_checkpoint",
                case.name,
                1,
                None,
                {"decisions": ["Run the agreed pilot"], "decision_memory_ids": [case.name]},
            )
            for index, (result, observation) in enumerate(observations):
                task = "pilot-" + str(index)
                store.create_task(mission_id=case.name, task_id=task, title="Run the sample")
                store.update_task(
                    mission_id=case.name, task_id=task, status="completed", result={"sample": index}
                )
                reports.append(
                    dict(
                        mission_id=case.name,
                        checkpoint_seq=checkpoint["event_seq"],
                        decision_index=0,
                        action_seq=store.events(case.name)[-1].seq,
                        memory_id=case.name,
                        scope="handoff",
                        result=result,
                        observation=observation,
                        source=f"report/{case.name}/{index}",
                    )
                )
    results = []
    for arm in ("before_outcomes", "after_outcomes"):
        if arm == "after_outcomes":
            with VaultZetaStore(path) as store:
                store.db.create_function("current_timestamp", 0, lambda: "2025-01-09 00:00:00")
                for report in reports:
                    record_outcome(store, **report)
        with VaultZetaStore(path, read_only=True) as reader:
            trials = evaluate(reader, decide, ["context_pack"], cases=[case for case, _, _ in SCENARIOS])
            results.extend({**trial, "arm": arm} for trial in trials)
    return results
