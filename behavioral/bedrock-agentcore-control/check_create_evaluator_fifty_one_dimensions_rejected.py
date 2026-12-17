"""create-evaluator-fifty-one-dimensions-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-evaluator-fifty-one-dimensions-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_JUDGE_MODEL = "us.amazon.nova-micro-v1:0"


def _scale() -> list:
    return [
        {"label": "fail", "value": 0.0, "definition": "The response misses the criterion"},
        {"label": "pass", "value": 1.0, "definition": "The response meets the criterion"},
    ]


def _judge_config(dimension_count: int) -> dict:
    """An LLM-as-a-judge configuration whose multi-dimensional scale has ``dimension_count`` entries."""
    return {"llmAsAJudge": {
        "instructions": "Grade the agent turn on each listed dimension.\n\nContext: {context}",
        "modelConfig": {"bedrockEvaluatorModelConfig": {"modelId": _JUDGE_MODEL}},
        "ratingScale": {"multiDimensional": [
            {
                "dimensionName": f"dim_{i:02d}",
                "dimensionInstruction": f"Criterion number {i}: the reply stays on topic.",
                "dimensionRatingScale": {"numerical": _scale()},
            }
            for i in range(dimension_count)
        ]},
    }}


def _gone_or_raise(fn) -> None:
    """Run a delete, treating only ResourceNotFoundException as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _until_settled(read, budget_s: float = 180.0) -> dict:
    """Poll ``read()`` while the evaluator is CREATING or UPDATING; raise past the budget."""
    stop = time.monotonic() + budget_s
    while True:
        cur = read()
        if cur["status"] not in ("CREATING", "UPDATING"):
            return cur
        if time.monotonic() > stop:
            raise AssertionError(f"evaluator still {cur['status']!r} after {budget_s}s")
        time.sleep(2)


def _rejection(call):
    """(code, message) of the refusal ``call`` gets; acceptance raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call was accepted: {out!r}")


def _evaluator_names(ac, max_pages: int = 20) -> set:
    """Every evaluator name ListEvaluators returns; raise if the listing does not end in the bound."""
    names, token = set(), None
    for _ in range(max_pages):
        page = ac.list_evaluators(**({"nextToken": token} if token else {}))
        names.update(e["evaluatorName"] for e in page["evaluators"])
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError(f"ListEvaluators still paging after {max_pages} pages; absence unproven")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A multi-dimensional rating scale holds at most 50 dimensions: 50 are stored and read back
    in order, while 51 are refused by the length bound and no evaluator is created.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    ac = ctx.client("bedrock-agentcore-control")
    stem = ctx.unique_name("sim2real_dims_").replace("-", "_")[:40]

    at_limit = ac.create_evaluator(
        evaluatorName=f"{stem}_ok", evaluatorConfig=_judge_config(50), level="TRACE",
        tags={"sim2real": "true"},
    )
    ev_id = at_limit["evaluatorId"]
    ctx.on_cleanup(lambda: _gone_or_raise(lambda: ac.delete_evaluator(evaluatorId=ev_id)))
    stored = _until_settled(lambda: ac.get_evaluator(evaluatorId=ev_id))
    assert stored["status"] == "ACTIVE", f"50-dimension evaluator settled as {stored['status']!r}"
    names = [
        d["dimensionName"]
        for d in stored["evaluatorConfig"]["llmAsAJudge"]["ratingScale"]["multiDimensional"]
    ]
    assert names == [f"dim_{i:02d}" for i in range(50)], (
        f"stored {len(names)} dimensions, first/last {names[:1]!r}/{names[-1:]!r}"
    )

    over_name = f"{stem}_over"
    got = _rejection(lambda: ac.create_evaluator(
        evaluatorName=over_name, evaluatorConfig=_judge_config(51), level="TRACE",
        tags={"sim2real": "true"},
    ))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'evaluatorConfig.llmAsAJudge.ratingScale."
        "multiDimensional' failed to satisfy constraint: Member must have length less than or "
        "equal to 50",
    )
    assert got == expected, f"51 dimensions answered {got!r}, expected {expected!r}"

    seen = _evaluator_names(ac)
    assert f"{stem}_ok" in seen, "the 50-dimension evaluator is missing from ListEvaluators"
    assert over_name not in seen, "ListEvaluators shows an evaluator for the refused 51-dimension request"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
