"""list-evaluators-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-evaluators-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_JUDGE_MODEL = "global.amazon.nova-2-lite-v1:0"
_FORGED_TOKEN = "c2ltMnJlYWxuZXZlcmlzc3VlZA"
_EXPECTED_MESSAGE = "Invalid nextToken"
_GONE_MESSAGE = "Evaluator does not exist"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _read_until_gone(bac, evaluator_id: str) -> tuple[str, str]:
    """GetEvaluator until it is refused, within 120 s; returns the refusal's (code, message)."""
    deadline = time.monotonic() + 120.0
    while True:
        try:
            status = bac.get_evaluator(evaluatorId=evaluator_id)["status"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"a deleted evaluator still reads in status {status!r} after 120 s")
        time.sleep(2.0)


def _drop_evaluator(bac, evaluator_id: str) -> None:
    """Delete one evaluator; only its own not-found code means it is already gone."""
    try:
        bac.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListEvaluators follows a nextToken it issued to the next page, but refuses a token it never
    issued with ValidationException instead of serving any page; each deleted evaluator then reads
    as not found."""
    bac = ctx.client("bedrock-agentcore-control")
    own: list[str] = []
    for label in ("alpha", "beta"):
        created = bac.create_evaluator(
            evaluatorName=ctx.unique_name(f"sim2real_tok_{label}_").replace("-", "_"),
            evaluatorConfig={
                "llmAsAJudge": {
                    "instructions": f"Decide whether the reply mentions {label}.\n\nContext: {{context}}",
                    "modelConfig": {"bedrockEvaluatorModelConfig": {"modelId": _JUDGE_MODEL}},
                    "ratingScale": {
                        "categorical": [
                            {"label": "absent", "definition": f"No mention of {label}"},
                            {"label": "present", "definition": f"Mentions {label}"},
                        ]
                    },
                }
            },
            level="SESSION",
            tags={"sim2real": CHECK},
        )
        evaluator_id = created["evaluatorId"]
        ctx.on_cleanup(lambda eid=evaluator_id: _drop_evaluator(bac, eid))
        assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}", evaluator_id), (
            f"evaluatorId has an unexpected shape ({len(evaluator_id)} characters)"
        )
        own.append(evaluator_id)

    deadline = time.monotonic() + 120.0
    while True:
        first = bac.list_evaluators(maxResults=1)
        issued = first.get("nextToken")
        if issued:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"maxResults=1 never issued a nextToken; first page {first['evaluators']!r}")
        time.sleep(2.0)
    assert len(first["evaluators"]) == 1, f"maxResults=1 returned {len(first['evaluators'])} evaluators"

    followed = bac.list_evaluators(maxResults=1, nextToken=issued)
    assert len(followed["evaluators"]) == 1, (
        f"the issued token served {len(followed['evaluators'])} evaluators, expected 1"
    )
    assert followed["evaluators"][0]["evaluatorId"] != first["evaluators"][0]["evaluatorId"], (
        "the issued token served the first page again"
    )

    got = _refusal(lambda: bac.list_evaluators(maxResults=1, nextToken=_FORGED_TOKEN))
    assert got == ("ValidationException", _EXPECTED_MESSAGE), (
        f"an unissued nextToken gave {got!r}, expected ('ValidationException', {_EXPECTED_MESSAGE!r})"
    )

    again = bac.list_evaluators(maxResults=1, nextToken=issued)
    assert [e["evaluatorId"] for e in again["evaluators"]] == [
        e["evaluatorId"] for e in followed["evaluators"]
    ], "the issued token served a different page after the forged token was refused"

    for evaluator_id in own:
        bac.delete_evaluator(evaluatorId=evaluator_id)
        gone = _read_until_gone(bac, evaluator_id)
        assert gone == ("ResourceNotFoundException", _GONE_MESSAGE), (
            f"a deleted evaluator read back {gone!r}, expected ('ResourceNotFoundException', {_GONE_MESSAGE!r})"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
