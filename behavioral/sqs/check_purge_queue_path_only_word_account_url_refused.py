"""purge-queue-path-only-word-account-url-refused."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "purge-queue-path-only-word-account-url-refused"
GROUP = "errors"
SERVICES = ["sqs"]

_BODY = "survives-a-refused-purge"


def _budget_s(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """A wait bounded by cap_s and by the runner's remaining time less reserve_s, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PurgeQueue given a path-only QueueUrl whose account segment is a word is refused as
    InvalidAddress naming the service endpoint; the stored message survives, a purge of the real
    queue empties it, and an immediate second purge is refused as already in progress.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-sqs-purgepath-")
    url = sqs.create_queue(QueueName=name)["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )

    sent = sqs.send_message(QueueUrl=url, MessageBody=_BODY)

    endpoint = ctx.service_url(f"https://sqs.{ctx.region}.amazonaws.com")
    code, message = _refusal(lambda: sqs.purge_queue(QueueUrl=f"/queue-owner/{name}"))
    expected = f"The address {endpoint}/ is not valid for this endpoint."
    assert code == "InvalidAddress", f"a word account segment gave code {code!r}"
    assert message == expected, f"InvalidAddress message was {message!r}, expected {expected!r}"

    got = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10, VisibilityTimeout=0
    ).get("Messages", [])
    assert [(m["MessageId"], m["Body"]) for m in got] == [(sent["MessageId"], _BODY)], (
        f"after the refused purge the queue returned {[(m['MessageId'], m['Body']) for m in got]!r}, "
        f"expected only the stored message"
    )

    sqs.purge_queue(QueueUrl=url)
    code, message = _refusal(lambda: sqs.purge_queue(QueueUrl=url))
    head, tail = "Only one PurgeQueue operation on ", " is allowed every 60 seconds."
    assert code == "AWS.SimpleQueueService.PurgeQueueInProgress", (
        f"a second purge right after the first gave code {code!r}"
    )
    assert message.startswith(head) and message.endswith(tail), (
        f"PurgeQueueInProgress message was {message!r}, expected {head!r} + the queue name + {tail!r}"
    )

    # AWS deletes purged messages within 60 seconds; the stored message is still visible, so a
    # purge that removed nothing keeps returning it.
    deadline = time.monotonic() + _budget_s(ctx, 120.0, 30.0)
    while sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=1, VisibilityTimeout=0
    ).get("Messages"):
        if time.monotonic() > deadline:
            raise AssertionError("the stored message was still delivered long after the purge")
        time.sleep(1)
    left = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get(
        "Messages", []
    )
    assert left == [], f"a long poll after the purge returned {len(left)} message(s), expected none"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
