"""change-message-visibility-batch-refusing-every-entry-still-answers."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-message-visibility-batch-refusing-every-entry-still-answers"
GROUP = "batch-visibility"
SERVICES = ["sqs"]

_HOLD_S = 600
_RANGE_REASON = "VisibilityTimeout must be an integer between 0 and 43200."
_BAD_HANDLE_TEXT = "The input receipt handle is invalid."


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the queue's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _collect(sqs, url: str, want: int, hold_s: int) -> dict:
    """Receive until ``want`` distinct bodies arrive; body -> message, each held ``hold_s``."""
    found: dict = {}
    deadline = time.monotonic() + 60
    while len(found) < want and time.monotonic() < deadline:
        page = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            VisibilityTimeout=hold_s, MessageSystemAttributeNames=["ApproximateReceiveCount"],
        ).get("Messages", [])
        for msg in page:
            found.setdefault(msg["Body"], msg)
    assert len(found) == want, f"received bodies {sorted(found)!r}, expected {want} distinct ones"
    return found


def _counts(sqs, url: str) -> tuple:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A visibility batch whose every entry is invalid still answers: Successful is empty, Failed
    names each entry with its own code and reason, and every in-flight message stays hidden.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-cmvb-allfail-")[:70] + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))

    # Two message groups, so a FIFO receive can hand out both messages at once.
    sqs.send_message(QueueUrl=url, MessageBody="lower-edge", MessageGroupId="ga")
    sqs.send_message(QueueUrl=url, MessageBody="upper-edge", MessageGroupId="gb")
    held = _collect(sqs, url, 2, _HOLD_S)
    lower = held["lower-edge"]["ReceiptHandle"]
    upper = held["upper-edge"]["ReceiptHandle"]

    refused = sqs.change_message_visibility_batch(QueueUrl=url, Entries=[
        {"Id": "below", "ReceiptHandle": lower, "VisibilityTimeout": -1},
        {"Id": "above", "ReceiptHandle": upper, "VisibilityTimeout": 43201},
        {"Id": "forged", "ReceiptHandle": "not-a-receipt-handle", "VisibilityTimeout": 0},
    ])
    status = refused["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch refusing every entry answered HTTP {status!r}, expected 200"
    assert refused.get("Successful", []) == [], (
        f"Successful was {refused.get('Successful')!r}, expected no accepted entry"
    )
    failed = {e["Id"]: (e.get("Code"), e.get("SenderFault"), e.get("Message"))
              for e in refused.get("Failed", [])}
    assert len(refused.get("Failed", [])) == 3, (
        f"Failed held {len(refused.get('Failed', []))} entries, expected one per request entry"
    )
    expected = {
        "below": ("InvalidParameterValue", True,
                  f"Value -1 for parameter VisibilityTimeout is invalid. Reason: {_RANGE_REASON}"),
        "above": ("InvalidParameterValue", True,
                  f"Value 43201 for parameter VisibilityTimeout is invalid. Reason: {_RANGE_REASON}"),
        "forged": ("ReceiptHandleIsInvalid", True, _BAD_HANDLE_TEXT),
    }
    assert failed == expected, f"Failed entries were {failed!r}, expected {expected!r}"

    # FIFO never redelivers an in-flight message, so an empty receive means no entry applied.
    leaked = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
    ).get("Messages", [])
    assert leaked == [], (
        f"after the refused batch the queue handed out {[m['Body'] for m in leaked]!r}; "
        f"no refused entry may change a message's visibility"
    )
    # The approximate counters converge shortly after a receive; poll until they settle.
    deadline = time.monotonic() + 30
    while True:
        counts = _counts(sqs, url)
        if counts == ("0", "2") or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert counts == ("0", "2"), (
        f"(visible, in flight) was {counts!r} after the refused batch, expected ('0', '2')"
    )

    # Legal neighbour: the same two handles at VisibilityTimeout 0 are both accepted.
    released = sqs.change_message_visibility_batch(QueueUrl=url, Entries=[
        {"Id": "below", "ReceiptHandle": lower, "VisibilityTimeout": 0},
        {"Id": "above", "ReceiptHandle": upper, "VisibilityTimeout": 0},
    ])
    ok = sorted(e["Id"] for e in released.get("Successful", []))
    assert ok == ["above", "below"], f"release batch Successful ids {ok!r}, expected both"
    assert released.get("Failed", []) == [], f"release batch Failed {released.get('Failed')!r}"

    again = _collect(sqs, url, 2, 30)
    receives = {body: m["Attributes"]["ApproximateReceiveCount"] for body, m in again.items()}
    assert receives == {"lower-edge": "2", "upper-edge": "2"}, (
        f"receive counts after release were {receives!r}; each message is on its second receive"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
