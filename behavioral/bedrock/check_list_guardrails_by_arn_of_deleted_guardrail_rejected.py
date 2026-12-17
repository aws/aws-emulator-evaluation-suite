"""list-guardrails-by-arn-of-deleted-guardrail-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-guardrails-by-arn-of-deleted-guardrail-rejected"
GROUP = "lifecycle"
SERVICES = ["bedrock"]

_SETTLE_S = 180.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assert_guardrail_shape(ctx, gid: str, arn: str) -> None:
    """The id is lowercase alphanumeric and the ARN is a guardrail ARN in this Region ending in that id."""
    assert re.fullmatch(r"[a-z0-9]{1,64}", gid), f"a guardrail id of {len(gid)} chars is not lowercase alphanumeric"
    pattern = rf"arn:aws:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:guardrail/{re.escape(gid)}"
    assert re.fullmatch(pattern, arn), "a created guardrail's ARN is not arn:aws:bedrock:<region>:<12 digits>:guardrail/<id>"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _await_ready(bedrock, gid: str) -> None:
    deadline = time.monotonic() + _SETTLE_S
    status = None
    while time.monotonic() < deadline:
        status = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
        if status == "READY":
            return
        time.sleep(2)
    raise AssertionError(f"guardrail DRAFT stayed {status!r} for {_SETTLE_S}s")


def _poll_refusal(fn) -> tuple[str, str]:
    """Poll until ``fn`` is refused: a delete is only eventually visible to reads."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted guardrail still listed after {_SETTLE_S}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a guardrail is deleted, ListGuardrails given its ARN is refused as not found instead of
    returning an empty list, while the same call on a live sibling guardrail still lists it."""
    bedrock = ctx.client("bedrock")
    made = {}
    for label in ("gone", "kept"):
        resp = bedrock.create_guardrail(
            name=ctx.unique_name(f"sim2real-grdel-{label}-"),
            blockedInputMessaging="This request cannot be answered.",
            blockedOutputsMessaging="This answer cannot be shown.",
            wordPolicyConfig={"wordsConfig": [{"text": f"banned{label}"}]},
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        gid = resp["guardrailId"]
        ctx.on_cleanup(
            _teardown(lambda g=gid: bedrock.delete_guardrail(guardrailIdentifier=g), "ResourceNotFoundException")
        )
        _assert_guardrail_shape(ctx, gid, resp["guardrailArn"])
        made[label] = (gid, resp["guardrailArn"])
    gone_id, gone_arn = made["gone"]
    kept_id, kept_arn = made["kept"]

    _await_ready(bedrock, gone_id)
    before = [g["version"] for g in bedrock.list_guardrails(guardrailIdentifier=gone_arn)["guardrails"]]
    assert before == ["DRAFT"], f"the live guardrail listed by ARN gave versions {before!r}"

    bedrock.delete_guardrail(guardrailIdentifier=gone_id)
    got = _poll_refusal(lambda: bedrock.list_guardrails(guardrailIdentifier=gone_arn))
    gone = ("ResourceNotFoundException", "This guardrail does not exist.")
    assert got == gone, f"listing a deleted guardrail's ARN gave {got!r}"

    read = _refusal(lambda: bedrock.get_guardrail(guardrailIdentifier=gone_id))
    assert read == gone, f"reading the deleted guardrail gave {read!r}"

    _await_ready(bedrock, kept_id)
    kept = bedrock.list_guardrails(guardrailIdentifier=kept_arn)["guardrails"]
    assert [(g["id"], g["version"]) for g in kept] == [(kept_id, "DRAFT")], (
        f"the live sibling listed by ARN gave {len(kept)} summaries, versions {[g['version'] for g in kept]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
