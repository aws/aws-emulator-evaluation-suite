"""create-queue-policy-over-twenty-statements-creates-nothing-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-policy-over-twenty-statements-creates-nothing-rejected"
GROUP = "queue-policy"
SERVICES = ["sqs"]

_STATEMENT_CAP = 20
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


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


def _grants(queue_arn: str, root: str, how_many: int) -> str:
    """A policy document with ``how_many`` statements letting the owning account read attributes."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": f"ReadAttrs{k}", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "sqs:GetQueueAttributes", "Resource": queue_arn}
            for k in range(how_many)
        ],
    })


def _drop_by_name(sqs, name: str) -> None:
    """Delete the queue called ``name`` if one exists."""
    sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=name)["QueueUrl"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateQueue with a Policy attribute of 20 statements creates the queue holding all 20;
    with 21 it answers InvalidParameterValue and no queue of that name exists afterwards.
    """
    sqs = ctx.client("sqs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"

    def arn_of(queue_name: str) -> str:
        return f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{queue_name}"

    kept = ctx.unique_name("sim2real-cq20stmt-")
    url = sqs.create_queue(
        QueueName=kept, tags={"sim2real": CHECK},
        Attributes={"Policy": _grants(arn_of(kept), root, _STATEMENT_CAP)},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))
    stored = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy", "QueueArn"])
    sids = sorted(s["Sid"] for s in json.loads(stored["Attributes"]["Policy"])["Statement"])
    assert sids == sorted(f"ReadAttrs{k}" for k in range(_STATEMENT_CAP)), (
        f"the 20-statement queue holds statement ids {sids!r}"
    )
    assert stored["Attributes"]["QueueArn"] == arn_of(kept), (
        f"the created queue's ARN has an unexpected form: {stored['Attributes']['QueueArn']!r}"
    )

    refused = ctx.unique_name("sim2real-cq21stmt-")
    # Registered before the call: a target that wrongly accepts it leaves a queue behind.
    ctx.on_cleanup(_teardown(lambda: _drop_by_name(sqs, refused), _GONE))
    got = _refusal(lambda: sqs.create_queue(
        QueueName=refused, tags={"sim2real": CHECK},
        Attributes={"Policy": _grants(arn_of(refused), root, _STATEMENT_CAP + 1)},
    ))
    assert got == ("InvalidParameterValue", "21 statements were found in the submitted policy, max allowed is 20"), (
        f"CreateQueue with a 21-statement policy answered {got!r}"
    )
    lookup = _refusal(lambda: sqs.get_queue_url(QueueName=refused))
    assert lookup == (_GONE, "The specified queue does not exist."), (
        f"after the refused CreateQueue, GetQueueUrl answered {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
