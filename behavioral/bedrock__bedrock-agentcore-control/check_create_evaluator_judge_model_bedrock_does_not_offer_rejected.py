"""create-evaluator-judge-model-bedrock-does-not-offer-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-evaluator-judge-model-bedrock-does-not-offer-rejected"
GROUP = "evaluator-judge-model"
SERVICES = ["bedrock", "bedrock-agentcore-control"]

_OFFERED = "amazon.nova-lite-v1:0"
_UNOFFERED = "amazon.nova-lite-v9:0"
_RUBRIC = "Judge whether the reply in {context} answers the question that was asked."
_UNKNOWN_MODEL = "The provided model identifier is invalid."
_ID_TAIL = r"-[a-zA-Z0-9]{10}"


def _judge(model_id: str) -> dict:
    """A session-level LLM-as-a-judge configuration scored by ``model_id``."""
    return {"llmAsAJudge": {
        "instructions": _RUBRIC,
        "ratingScale": {"categorical": [
            {"label": "Answered", "definition": "The reply answers the question."},
            {"label": "Missed", "definition": "The reply does not answer the question."},
        ]},
        "modelConfig": {"bedrockEvaluatorModelConfig": {"modelId": model_id}},
    }}


def _settle(ctx, control, evaluator_id: str) -> dict:
    """Read the evaluator until it leaves CREATING, within the check's remaining time."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(240.0, left - 60))
    while True:
        got = control.get_evaluator(evaluatorId=evaluator_id)
        if got["status"] != "CREATING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still CREATING when the wait ran out: {got['status']!r}")
        time.sleep(2)


def _drop(control, evaluator_id: str) -> None:
    """Delete the evaluator and wait until it reads not found."""
    try:
        control.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 120
    while True:
        try:
            state = control.get_evaluator(evaluatorId=evaluator_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still reads {state!r} after its delete")
        time.sleep(2)


def _names(control) -> list:
    """Every evaluator name ListEvaluators returns, across all pages."""
    return [e["evaluatorName"]
            for page in control.get_paginator("list_evaluators").paginate()
            for e in page["evaluators"]]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEvaluator checks its judge model with Bedrock: an id Bedrock refuses is rejected with
    ValidationException carrying Bedrock's refusal and creates nothing, while the same evaluator
    naming a model Bedrock offers becomes ACTIVE.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations-encryption.html
    """
    bedrock = ctx.client("bedrock")
    control = ctx.client("bedrock-agentcore-control")

    offered = bedrock.get_foundation_model(modelIdentifier=_OFFERED)["modelDetails"]
    assert offered["modelId"] == _OFFERED, f"Bedrock describes {offered['modelId']!r}"
    assert "ON_DEMAND" in offered["inferenceTypesSupported"], (
        f"{_OFFERED} lists inference types {offered['inferenceTypesSupported']!r}"
    )
    try:
        missing = bedrock.get_foundation_model(modelIdentifier=_UNOFFERED)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert missing == ("ValidationException", _UNKNOWN_MODEL), (
        f"Bedrock answered {missing!r} for the unoffered model id"
    )

    stem = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real_judge_"))[:44]
    kept_name, refused_name = stem + "_ok", stem + "_no"

    made = control.create_evaluator(
        evaluatorName=kept_name, level="SESSION", evaluatorConfig=_judge(_OFFERED),
        tags={"sim2real": CHECK},
    )
    kept_id = made["evaluatorId"]
    ctx.on_cleanup(lambda eid=kept_id: _drop(control, eid))
    assert re.fullmatch(re.escape(kept_name) + _ID_TAIL, kept_id), f"evaluator id {kept_id!r}"
    assert made["status"] in ("CREATING", "ACTIVE"), f"create answered status {made['status']!r}"
    settled = _settle(ctx, control, kept_id)
    assert settled["status"] == "ACTIVE", f"the offered-model evaluator ended {settled['status']!r}"
    stored = settled["evaluatorConfig"]["llmAsAJudge"]["modelConfig"]["bedrockEvaluatorModelConfig"]
    assert stored["modelId"] == _OFFERED, f"the evaluator stores judge model {stored['modelId']!r}"

    try:
        answer = control.create_evaluator(
            evaluatorName=refused_name, level="SESSION", evaluatorConfig=_judge(_UNOFFERED),
            tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        stray_id = answer["evaluatorId"]
        ctx.on_cleanup(lambda eid=stray_id: _drop(control, eid))
        assert re.fullmatch(re.escape(refused_name) + _ID_TAIL, stray_id), f"evaluator id {stray_id!r}"
        raise AssertionError(f"an evaluator judged by {_UNOFFERED} was accepted: {answer['status']!r}")
    # The message embeds Bedrock's own refusal of the id, a request id no API returns and the
    # number of attempts Bedrock's internal client made, which is not the caller's to fix.
    head = (f"Bedrock inference configuration validation failed for model '{_UNOFFERED}': "
            f"{missing[1]} (Service: BedrockRuntime, Status Code: 400, Request ID: ")
    tail = r"\) \(SDK Attempt Count: \d+\)"
    assert got[0] == "ValidationException" and got[1].startswith(head) and re.search(tail + "$", got[1]), (
        f"the unoffered judge model was refused as {got!r}, expected ValidationException {head!r}...{tail!r}"
    )

    deadline = time.monotonic() + 60
    listed = _names(control)
    while kept_name not in listed and time.monotonic() < deadline:
        time.sleep(2)  # a list read after the create may trail it
        listed = _names(control)
    assert listed.count(kept_name) == 1, f"ListEvaluators holds {listed.count(kept_name)} accepted ones"
    assert refused_name not in listed, "ListEvaluators names an evaluator under the refused name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
