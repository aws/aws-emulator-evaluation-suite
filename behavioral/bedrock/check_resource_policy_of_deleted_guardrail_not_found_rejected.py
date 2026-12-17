"""resource-policy-of-deleted-guardrail-not-found-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-policy-of-deleted-guardrail-not-found-rejected"
GROUP = "lifecycle"
SERVICES = ["bedrock"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _wait_status(bedrock, guardrail_id: str, want: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id)["status"]
        if status == want:
            return
        time.sleep(2)
    raise AssertionError(f"guardrail stayed {status!r}, never {want!r} within {budget_s:.0f}s")


def _wait_gone(bedrock, guardrail_id: str, budget_s: float = 120.0) -> tuple[str, str]:
    """Poll GetGuardrail until it is refused; return that refusal."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            bedrock.get_guardrail(guardrailIdentifier=guardrail_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(2)
    raise AssertionError(f"guardrail still readable {budget_s:.0f}s after DeleteGuardrail")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A guardrail's resource policy goes with the guardrail: once it is deleted, GetResourcePolicy
    and PutResourcePolicy on its ARN are refused as not found, though both worked while it lived.
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-gr-rbp-gone-")
    created = bedrock.create_guardrail(
        name=name,
        blockedInputMessaging="Input refused by policy.",
        blockedOutputsMessaging="Output refused by policy.",
        wordPolicyConfig={"wordsConfig": [{"text": "quarantinedphrase"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id = created["guardrailId"]
    guardrail_arn = created["guardrailArn"]
    ctx.on_cleanup(
        _teardown(
            lambda gid=guardrail_id: bedrock.delete_guardrail(guardrailIdentifier=gid),
            "ResourceNotFoundException",
        )
    )
    _wait_status(bedrock, guardrail_id, "READY")

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "OwnAccountApply",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "bedrock:ApplyGuardrail",
                "Resource": guardrail_arn,
            }
        ],
    }
    put = bedrock.put_resource_policy(resourceArn=guardrail_arn, resourcePolicy=json.dumps(policy))
    assert put["resourceArn"] == guardrail_arn, (
        f"PutResourcePolicy answered for another resource: shape {put['resourceArn'][:30]!r}..."
    )
    ctx.on_cleanup(
        _teardown(
            lambda arn=guardrail_arn: bedrock.delete_resource_policy(resourceArn=arn),
            "ResourceNotFoundException",
        )
    )

    # Positive control: while the guardrail lives, its policy reads back as written.
    live = json.loads(bedrock.get_resource_policy(resourceArn=guardrail_arn)["resourcePolicy"])
    assert live == policy, f"GetResourcePolicy on the live guardrail returned {live!r}"

    bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    gone = _wait_gone(bedrock, guardrail_id)
    assert gone[0] == "ResourceNotFoundException", (
        f"GetGuardrail after DeleteGuardrail gave {gone!r}, expected ResourceNotFoundException"
    )

    got = _refusal(lambda: bedrock.get_resource_policy(resourceArn=guardrail_arn))
    expected = ("ResourceNotFoundException", "This guardrail does not exist.")
    assert got == expected, f"GetResourcePolicy on the deleted guardrail gave {got!r}, expected {expected!r}"

    put_again = _refusal(
        lambda: bedrock.put_resource_policy(
            resourceArn=guardrail_arn, resourcePolicy=json.dumps(policy)
        )
    )
    expected_put = ("ResourceNotFoundException", "This guardrail does not exist.")
    assert put_again == expected_put, (
        f"PutResourcePolicy on the deleted guardrail gave {put_again!r}, expected {expected_put!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
