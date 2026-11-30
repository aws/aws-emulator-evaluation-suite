"""set-queue-attributes-policy-over-twenty-statements-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-queue-attributes-policy-over-twenty-statements-rejected"
GROUP = "queue-policy"
SERVICES = ["sqs"]

_MAX_STATEMENTS = 20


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


def _document(queue_arn: str, owner_root: str, count: int) -> str:
    """A queue policy of ``count`` statements, each granting the owning account one send."""
    statements = [
        {"Sid": f"OwnerSend{n:02d}", "Effect": "Allow", "Principal": {"AWS": owner_root},
         "Action": "sqs:SendMessage", "Resource": queue_arn}
        for n in range(count)
    ]
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _sids(sqs, url: str) -> list[str]:
    """The statement ids of the queue's stored policy, in stored order."""
    stored = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])["Attributes"]
    return [s["Sid"] for s in json.loads(stored["Policy"])["Statement"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetQueueAttributes stores a Policy of exactly 20 statements and refuses one of 21 with
    OverLimit, leaving the stored 20-statement policy in place.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-polstmts-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    partition = queue_arn.split(":")[1]
    owner_root = f"arn:{partition}:iam::{ctx.account}:root"

    sqs.set_queue_attributes(
        QueueUrl=url, Attributes={"Policy": _document(queue_arn, owner_root, _MAX_STATEMENTS)})
    expected = [f"OwnerSend{n:02d}" for n in range(_MAX_STATEMENTS)]
    assert _sids(sqs, url) == expected, (
        f"a 20-statement policy was stored with statement ids {_sids(sqs, url)!r}"
    )

    over = _MAX_STATEMENTS + 1
    got = _refusal(lambda: sqs.set_queue_attributes(
        QueueUrl=url, Attributes={"Policy": _document(queue_arn, owner_root, over)}))
    assert got == ("OverLimit", f"{over} statements were found in the submitted policy, max allowed is 20"), (
        f"a {over}-statement policy answered {got!r}"
    )
    after = _sids(sqs, url)
    assert after == expected, (
        f"the refused {over}-statement policy changed the stored statement ids to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
