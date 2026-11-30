"""send-message-batch-lowercase-trace-header-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-lowercase-trace-header-key-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_HEADER = "Root=1-6a1b2c3d-0123456789abcdef01234567;Parent=0a1b2c3d4e5f6071;Sampled=0"
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _guard(undo, *gone: str):
    """Cleanup wrapper: only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drain(sqs, url: str, until: set[str], budget_s: float = 60.0) -> tuple[float, dict]:
    """Receive and delete until every body in ``until`` arrived: (seconds taken, body -> message)."""
    start = time.monotonic()
    got: dict = {}
    while not until <= set(got):
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"in {budget_s}s only {sorted(got)!r} arrived, wanted {sorted(until)!r}")
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                     MessageSystemAttributeNames=["AWSTraceHeader"]).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            got[m["Body"]] = m
    return time.monotonic() - start, got


def _quiet(sqs, url: str, window_s: float) -> list[str]:
    """Bodies of every message received over ``window_s`` seconds (each one deleted)."""
    end = time.monotonic() + window_s
    seen: list[str] = []
    while time.monotonic() < end:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=1).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            seen.append(m["Body"])
    return seen


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """System attribute names are case-sensitive: in one SendMessageBatch the entry keyed
    'awstraceheader' fails alone as a sender fault and is never enqueued, while its neighbour keyed
    'AWSTraceHeader' is delivered with that header."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-sqs-trace-"),
                           tags={"sim2real": "sqs-trace-key-case"})["QueueUrl"]
    ctx.on_cleanup(_guard(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))

    value = {"DataType": "String", "StringValue": _HEADER}
    out = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "exact", "MessageBody": "sim2real-exact-case", "MessageSystemAttributes": {"AWSTraceHeader": value}},
        {"Id": "lower", "MessageBody": "sim2real-lower-case", "MessageSystemAttributes": {"awstraceheader": value}},
    ])
    ok = sorted(e["Id"] for e in out.get("Successful", []))
    assert ok == ["exact"], f"only the 'AWSTraceHeader' entry may succeed, Successful ids were {ok!r}"
    failed = [(e["Id"], e["Code"], e["Message"], e["SenderFault"]) for e in out.get("Failed", [])]
    want = [("lower", "InvalidParameterValue",
             "Message system attribute name 'awstraceheader' is invalid.", True)]
    assert failed == want, f"the lowercase-keyed entry must fail alone as {want!r}, got {failed!r}"

    latency, got = _drain(sqs, url, {"sim2real-exact-case"})
    header = got["sim2real-exact-case"].get("Attributes", {}).get("AWSTraceHeader")
    assert header == _HEADER, f"the accepted entry arrived with AWSTraceHeader {header!r}"
    late = _quiet(sqs, url, max(10.0, 3 * latency))
    extra = sorted(set(got) - {"sim2real-exact-case"}) + late
    assert extra == [], f"a refused batch entry was enqueued after all: {extra!r}"
    empty = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    deadline = time.monotonic() + 60.0
    while True:
        # the approximate counters converge after deletes; poll to the empty state
        depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(empty))["Attributes"]
        if depth == empty or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert depth == empty, (
        f"the queue must be empty once the accepted message is consumed, attributes {depth!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
