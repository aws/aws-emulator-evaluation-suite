"""change-visibility-path-only-word-account-url-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-visibility-path-only-word-account-url-refused"
GROUP = "errors"
SERVICES = ["sqs"]

_BODY = "stays-hidden-after-a-refused-change"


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


def _receive(sqs, url: str, wait_s: int, hide_s: int) -> list[dict]:
    """At most one message with its receive count, hidden for ``hide_s`` seconds once received."""
    return sqs.receive_message(
        QueueUrl=url,
        MaxNumberOfMessages=1,
        WaitTimeSeconds=wait_s,
        VisibilityTimeout=hide_s,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ChangeMessageVisibility with a valid receipt handle but a path-only QueueUrl whose account
    segment is a word is refused as InvalidAddress naming the service endpoint and leaves the
    message hidden; the same change on the real QueueUrl makes it receivable a second time.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-sqs-cmvpath-")
    url = sqs.create_queue(QueueName=name)["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )

    sent = sqs.send_message(QueueUrl=url, MessageBody=_BODY)
    first = _receive(sqs, url, wait_s=10, hide_s=300)
    assert [m["MessageId"] for m in first] == [sent["MessageId"]], (
        f"first receive returned {[m['MessageId'] for m in first]!r}, expected the sent message"
    )
    handle = first[0]["ReceiptHandle"]

    endpoint = ctx.service_url(f"https://sqs.{ctx.region}.amazonaws.com")
    code, message = _refusal(
        lambda: sqs.change_message_visibility(
            QueueUrl=f"/queue-owner/{name}", ReceiptHandle=handle, VisibilityTimeout=0
        )
    )
    expected = f"The address {endpoint}/ is not valid for this endpoint."
    assert code == "InvalidAddress", f"a word account segment gave code {code!r}"
    assert message == expected, f"InvalidAddress message was {message!r}, expected {expected!r}"

    hidden = _receive(sqs, url, wait_s=2, hide_s=60)
    assert hidden == [], (
        f"the refused change made the message visible: received {[m['MessageId'] for m in hidden]!r}"
    )

    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=handle, VisibilityTimeout=0)
    again = _receive(sqs, url, wait_s=10, hide_s=60)
    seen = [(m["MessageId"], m["Body"], m["Attributes"]["ApproximateReceiveCount"]) for m in again]
    assert seen == [(sent["MessageId"], _BODY, "2")], (
        f"after the valid change the queue returned {seen!r}, expected the message with receive count 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
