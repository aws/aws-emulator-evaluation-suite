"""create-queue-policy-statement-over-ten-conditions-creates-nothing-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-policy-statement-over-ten-conditions-creates-nothing-rejected"
GROUP = "queue-policy"
SERVICES = ["sqs"]

_CONDITION_CAP = 10
_ABSENT = "AWS.SimpleQueueService.NonExistentQueue"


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
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _guarded_policy(queue_arn: str, root: str, keys: int) -> dict:
    """One statement granting the owner ReceiveMessage behind ``keys`` principal-tag conditions."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "TaggedReceivers",
            "Effect": "Allow",
            "Principal": {"AWS": root},
            "Action": "sqs:ReceiveMessage",
            "Resource": queue_arn,
            "Condition": {"StringLike": {f"aws:PrincipalTag/tier-{c}": "gold*" for c in range(keys)}},
        }],
    }


def _drop_by_name(sqs, name: str) -> None:
    """Delete the queue called ``name`` if one exists."""
    sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=name)["QueueUrl"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateQueue accepts a Policy statement carrying 10 conditions and stores it; with 11 in
    the statement it answers InvalidParameterValue and creates no queue of that name.
    """
    sqs = ctx.client("sqs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"

    def arn_of(queue_name: str) -> str:
        return f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{queue_name}"

    accepted = ctx.unique_name("sim2real-cq10cond-")
    policy = _guarded_policy(arn_of(accepted), root, _CONDITION_CAP)
    url = sqs.create_queue(
        QueueName=accepted, tags={"sim2real": CHECK}, Attributes={"Policy": json.dumps(policy)},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _ABSENT))
    stored = json.loads(sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["Policy"])["Attributes"]["Policy"])
    kept = stored["Statement"][0]["Condition"]["StringLike"]
    assert kept == policy["Statement"][0]["Condition"]["StringLike"], (
        f"the 10-condition statement was stored with conditions {kept!r}"
    )

    refused = ctx.unique_name("sim2real-cq11cond-")
    # Registered before the call: a target that wrongly accepts it leaves a queue behind.
    ctx.on_cleanup(_teardown(lambda: _drop_by_name(sqs, refused), _ABSENT))
    over = _CONDITION_CAP + 1
    got = _refusal(lambda: sqs.create_queue(
        QueueName=refused, tags={"sim2real": CHECK},
        Attributes={"Policy": json.dumps(_guarded_policy(arn_of(refused), root, over))},
    ))
    assert got == (
        "InvalidParameterValue",
        f"{over} conditions were found in a statement from the submitted policy, max allowed is 10",
    ), f"CreateQueue with an {over}-condition statement answered {got!r}"
    lookup = _refusal(lambda: sqs.get_queue_url(QueueName=refused))
    assert lookup == (_ABSENT, "The specified queue does not exist."), (
        f"after the refused CreateQueue, GetQueueUrl answered {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
