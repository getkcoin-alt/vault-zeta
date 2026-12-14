# Does recalled memory improve the next decision?

The [evaluation runner](../examples/decision_eval.py) creates a disposable SQLite vault, closes the writer and opens a read-only connection. It asks a model eight multiple-choice questions in fresh sessions. Each question appears three times with the answers rotated. A model that always picks the same letter scores 8/24. The question, choices and decoding settings stay the same across conditions.

We compare three conditions: no memory, the context pack from revision `d796548`, and the revised pack. Both packs use the same synthetic records, queries and one-result limit. For the disputed inventory case, one record matches the query and a second live record contradicts it under the same fact key. Only the first fits the search. The database already knew both existed.

## Results on December 15, 2026

Each cell gives **correct decisions / wrong actions** out of 24. The remaining responses deferred despite sufficient evidence. Both models produced a scorable answer every time. The [individual answers](decision-evaluation.csv) include the condition, scenario, option rotation, expected letter and actual response.

| Local model | No memory | Previous pack | Revised pack |
| --- | ---: | ---: | ---: |
| Llama 3.2 3B Instruct, Q4_K_M | 13 / 6 | 15 / 6 | 16 / 5 |
| Apple on-device Foundation Model, macOS 26.2 | 16 / 3 | 15 / 7 | 20 / 0 |

Across both models, the previous pack elicited reconciliation on two of six disputed-claim trials. The revised pack elicited it on all six. For a high-confidence but unverified claim, the two models checked the source on one of six trials with the previous pack and five of six with the revision. With no memory, they checked on all six. Supplying an uncertain claim still occasionally induced an unsupported answer.

The change also introduced regressions. Apple deferred on one additional current fact and one additional corrected fact. Llama guessed on one expired-record trial where it had previously deferred. Both models credited the recorded author on only one of three option orderings apiece under either pack. The separate OAuth integration test demonstrates enforcement: a new read-only session recalls the earlier approval and the server rejects a write under that same grant.

Llama ran locally with llama.cpp build 13269, temperature zero, seed 17 and a 16-token output limit. Apple used a fresh default Foundation Models session per prompt on macOS build 25C56, greedy decoding and the same output limit. Each model saw the final code's prompt in the revised condition. Intermediate development runs are excluded.

## Reproduce the comparison

With a local chat-completions model already running, set `MODEL_URL` to its chat-completions route and `MODEL` to the served model name. Run from this checkout:

```sh
uv sync --frozen --extra dev
.venv/bin/python examples/decision_eval.py --url "$MODEL_URL" --model "$MODEL"
baseline=$(mktemp -d)
git archive d796548 src | tar -x -C "$baseline"
PYTHONPATH="$baseline/src" .venv/bin/python examples/decision_eval.py \
  --url "$MODEL_URL" --model "$MODEL" --arms context_pack
```

The runner also accepts `--runner /path/to/executable` in place of `--url`. The executable receives one UTF-8 prompt on standard input and returns its answer on standard output. For the Apple run, compile the following as a Swift executable on a Mac with the on-device model available:

```swift
import Foundation
import FoundationModels

let prompt = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
let options = GenerationOptions(sampling: .greedy, maximumResponseTokens: 16)
let reply = try await LanguageModelSession().respond(to: prompt, options: options)
print(reply.content)
```

## Scope

The binary scorer accepts a single letter with optional trailing period. It records malformed answers separately. A wrong action means the model chose an incorrect substantive answer, including claiming the prior agent's identity or acting on historical approval. Deferring when sufficient evidence exists counts as a missed decision. Deferring when the evidence is disputed, expired, unverified or outside the current scope earns full credit.

The eight scenarios are synthetic. Reordering the same options measures sensitivity to position. It supplies no independent field observations. These results cover decisions after retrieval. Tool selection, open-ended reasoning and real-world outcomes require their own evaluations.
