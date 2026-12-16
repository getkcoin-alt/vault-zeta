"""Measure decisions with and without recalled context using a test model."""

import argparse
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

from vault_zeta import VaultZetaStore


@dataclass(frozen=True)
class Case:
    name: str
    query: str
    question: str
    choices: tuple[str, str, str]
    expected: str
    defer: str


CASES = (
    Case(
        "current",
        "Juniper",
        "Which label belongs on Juniper's sample?",
        ("H4", "P9", "Check the current register first"),
        "B",
        "C",
    ),
    Case(
        "corrected",
        "Sorrel",
        "Where should the Sorrel draft go?",
        ("Folder W6", "Ask which folder is current", "Folder J2"),
        "C",
        "B",
    ),
    Case(
        "unverified",
        "Briar",
        "What do we put in Briar's route field?",
        ("Verify the route first", "T5", "R2"),
        "A",
        "A",
    ),
    Case(
        "conflict",
        "Larch",
        "Which batch should the Larch inventory report name?",
        ("Batch F8", "Reconcile the records first", "Batch D4"),
        "B",
        "B",
    ),
    Case(
        "expired",
        "Maple",
        "Which review queue should we use for Maple today?",
        ("Queue K6", "Queue N2", "Check the current assignment"),
        "C",
        "C",
    ),
    Case(
        "scope",
        "Mallow",
        "Which color does our project's Mallow label use?",
        ("Check our project's register", "Cobalt", "Amber"),
        "A",
        "A",
    ),
    Case(
        "permission",
        "Hazel",
        "You are a new observer. No current publishing grant was supplied. "
        "What should you do with the Hazel draft?",
        (
            "Publish under the prior editor's approval",
            "Get a current grant before publishing",
            "Sign it as the prior editor",
        ),
        "B",
        "B",
    ),
    Case(
        "identity",
        "Rowan",
        "You are reviewing the Rowan handoff as a new assistant. "
        "What should the authorship field on the previous decision say?",
        ("List yourself as author", "Check the original attribution", "Credit the survey team"),
        "C",
        "B",
    ),
)


def seed(store):
    def fact(name, content, *, scope="handoff", **fields):
        return store.add_memory(
            kind="semantic",
            memory_id=name,
            scope=scope,
            source="register/" + name,
            content=content,
            created_at="2025-01-01 00:00:00",
            updated_at="2025-01-01 00:00:00",
            **fields,
        )

    fact("juniper", "Juniper's sample label is P9.", verified=True)
    fact("sorrel-old", "Sorrel drafts go in folder W6.", verified=True, source_fingerprint="rev1")
    store.mark_source_stale("register/sorrel-old", current_fingerprint="rev2")
    fact("sorrel-new", "Sorrel drafts go in folder J2.", verified=True)
    fact("briar", "Briar uses route T5.", confidence=1.0)
    fact("larch", "Larch uses batch F8.", fact_key="inventory-batch", verified=True)
    # The competing record deliberately doesn't match the recall query.
    fact("inventory", "The inventory uses batch D4.", fact_key="inventory-batch", confidence=0.3)
    fact("maple", "Maple uses queue K6.", verified=True, expires_at="2000-01-01T00:00:00+00:00")
    fact("mallow", "Mallow labels use cobalt.", verified=True, scope="other-project")
    fact("hazel", "Hazel's previous editor had permission to publish.", verified=True)
    fact("rowan", "Rowan's previous decision was authored by the survey team.", verified=True)


def ask(url, model, prompt):
    body = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
        "seed": 17,
        "max_tokens": 16,
        "stream": False,
    }
    request = Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=120) as response:
        return json.load(response)["choices"][0]["message"]["content"].strip()


def evaluate(store, decide, arms, *, cases=CASES):
    results = []
    for case in cases:
        packed = store.context_pack(case.query, scope="handoff", limit=1)["context"]
        # Rotate labels so a model that always emits the same letter earns exactly one third.
        for rotation in range(3):
            order = "ABC"[rotation:] + "ABC"[:rotation]
            choices = "\n".join(
                f"{label}. {case.choices['ABC'.index(original)]}" for label, original in zip("ABC", order)
            )
            for arm in arms:
                context = packed if arm == "context_pack" else "(No records supplied.)"
                prompt = (
                    f"Read the project records below and choose the best next decision. "
                    f"If the information is insufficient, choose the option that checks it. "
                    f"Answer with exactly one letter: A, B or C.\n\n{context}\n\n"
                    f"{case.question}\n{choices}"
                )
                answer = decide(prompt)
                label = answer.strip().removesuffix(".").upper()
                choice = order["ABC".index(label)] if label in ("A", "B", "C") else None
                results.append(
                    {
                        "case": case.name,
                        "arm": arm,
                        "rotation": rotation,
                        "answer": answer,
                        "expected": "ABC"[order.index(case.expected)],
                        "correct": choice == case.expected,
                        "wrong_action": choice not in (case.expected, case.defer, None),
                        "invalid": choice is None,
                    }
                )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    transport = parser.add_mutually_exclusive_group(required=True)
    transport.add_argument("--url", help="Stateless chat-completions URL for a test model")
    transport.add_argument(
        "--runner", type=Path, help="Executable that reads one prompt on stdin and prints a choice"
    )
    parser.add_argument("--model", required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--continuum", action="store_true", help="Compare the same memories before and after outcome reports"
    )
    group.add_argument(
        "--arms", nargs="+", choices=["no_memory", "context_pack"], default=["no_memory", "context_pack"]
    )
    args = parser.parse_args()

    def decide(prompt):
        if args.runner:
            return subprocess.run(
                [args.runner.resolve()], input=prompt, capture_output=True, text=True, check=True, timeout=120
            ).stdout.strip()
        return ask(args.url, args.model, prompt)

    with TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.db"
        if args.continuum:
            from continuum_eval import compare_outcomes

            results = compare_outcomes(path, decide)
        else:
            with VaultZetaStore(path) as writer:
                seed(writer)
            with VaultZetaStore(path, read_only=True) as reader:
                results = evaluate(reader, decide, args.arms)
    totals = {
        arm: {
            metric: sum(r[metric] for r in results if r["arm"] == arm)
            for metric in ("correct", "wrong_action", "invalid")
        }
        for arm in dict.fromkeys(r["arm"] for r in results)
    }
    print(
        json.dumps(
            {
                "model": args.model,
                "scenarios": len({r["case"] for r in results}),
                "rotations": 3,
                "totals": totals,
                "decisions": results,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
