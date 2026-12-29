"""update-evaluator-judge-model-bedrock-does-not-offer-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-evaluator-judge-model-bedrock-does-not-offer-rejected"
GROUP = "evaluator-judge-model"
SERVICES = ["bedrock", "bedrock-agentcore-control"]

_FIRST = "amazon.nova-lite-v1:0"
_GEO = {"us": "us", "eu": "eu", "ap": "apac"}
_UNOFFERED = "amazon.nova-lite-v8:0"
_RUBRIC = "Decide whether the reply in {context} stays polite from start to finish."


def _judge(model_id: str) -> dict:
    """A session-level LLM-as-a-judge configuration scored by ``model_id``."""
    return {"llmAsAJudge": {
        "instructions": _RUBRIC,
        "ratingScale": {"categorical": [
            {"label": "Polite", "definition": "Every sentence of the reply is courteous."},
            {"label": "Rude", "definition": "Some sentence of the reply is discourteous."},
        ]},
        "modelConfig": {"bedrockEvaluatorModelConfig": {"modelId": model_id}},
    }}


def _settled(ctx, control, evaluator_id: str) -> dict:
    """Read the evaluator until it leaves CREATING or UPDATING, within the remaining time."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(240.0, left - 60))
    while True:
        got = control.get_evaluator(evaluatorId=evaluator_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still {got['status']!r} when the wait ran out")
        time.sleep(2)


def _geo_profile(region: str) -> str:
    """The cross-Region inference profile of the first judge model for ``region``'s geography."""
    geo = _GEO.get(region.split("-", 1)[0])
    assert geo is not None, f"no geographic inference profile prefix is known for {region!r}"
    return f"{geo}.{_FIRST}"


def _judge_model(evaluator: dict) -> str:
    """The judge model id an evaluator read stores."""
    return evaluator["evaluatorConfig"]["llmAsAJudge"]["modelConfig"][
        "bedrockEvaluatorModelConfig"]["modelId"]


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


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateEvaluator refuses a judge model id Bedrock refuses, leaving the evaluator ACTIVE on
    its stored model, and the same update naming a Bedrock inference profile then applies.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations-encryption.html
    """
    bedrock = ctx.client("bedrock")
    control = ctx.client("bedrock-agentcore-control")
    second = _geo_profile(ctx.region)

    found = bedrock.get_foundation_model(modelIdentifier=_FIRST)["modelDetails"]
    assert found["modelId"] == _FIRST, f"Bedrock describes {found['modelId']!r} for {_FIRST!r}"
    profile = bedrock.get_inference_profile(inferenceProfileIdentifier=second)
    assert profile["inferenceProfileId"] == second, f"Bedrock describes {profile['inferenceProfileId']!r}"
    assert profile["status"] == "ACTIVE", f"inference profile {second} reads {profile['status']!r}"
    try:
        missing = bedrock.get_foundation_model(modelIdentifier=_UNOFFERED)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert missing == ("ValidationException", "The provided model identifier is invalid."), (
        f"Bedrock answered {missing!r} for the unoffered model id"
    )

    name = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real_polite_"))[:48]
    made = control.create_evaluator(
        evaluatorName=name, level="SESSION", evaluatorConfig=_judge(_FIRST),
        tags={"sim2real": CHECK},
    )
    evaluator_id = made["evaluatorId"]
    ctx.on_cleanup(lambda eid=evaluator_id: _drop(control, eid))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", evaluator_id), f"evaluator id {evaluator_id!r}"
    first = _settled(ctx, control, evaluator_id)
    assert first["status"] == "ACTIVE", f"the new evaluator ended {first['status']!r}"
    assert _judge_model(first) == _FIRST, f"the evaluator stores judge model {_judge_model(first)!r}"

    try:
        answer = control.update_evaluator(evaluatorId=evaluator_id, evaluatorConfig=_judge(_UNOFFERED))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"an update to judge model {_UNOFFERED} was accepted: {answer['status']!r}")
    # The message embeds Bedrock's own refusal of the id, a request id no API returns and the
    # number of attempts Bedrock's internal client made, which is not the caller's to fix.
    head = (f"Bedrock inference configuration validation failed for model '{_UNOFFERED}': "
            f"{missing[1]} (Service: BedrockRuntime, Status Code: 400, Request ID: ")
    tail = r"\) \(SDK Attempt Count: \d+\)"
    assert got[0] == "ValidationException" and got[1].startswith(head) and re.search(tail + "$", got[1]), (
        f"the unoffered judge model update was refused as {got!r}, expected ValidationException "
        f"{head!r}...{tail!r}"
    )

    kept = _settled(ctx, control, evaluator_id)
    assert kept["status"] == "ACTIVE", f"after the refused update the evaluator reads {kept['status']!r}"
    assert _judge_model(kept) == _FIRST, (
        f"the refused update changed the stored judge model to {_judge_model(kept)!r}"
    )

    control.update_evaluator(evaluatorId=evaluator_id, evaluatorConfig=_judge(second))
    moved = _settled(ctx, control, evaluator_id)
    assert moved["status"] == "ACTIVE", f"after the accepted update the evaluator reads {moved['status']!r}"
    assert _judge_model(moved) == second, (
        f"the accepted update left judge model {_judge_model(moved)!r}, expected {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
