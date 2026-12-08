"""queue-url-with-an-extra-path-segment-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-url-with-an-extra-path-segment-rejected"
GROUP = "queue-addressing"
SERVICES = ["sqs"]

_MISSING = "AWS.SimpleQueueService.NonExistentQueue"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _bodies(sqs, url: str) -> list[dict]:
    reply = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    return reply.get("Messages", [])


def _latency(observe, *, budget_s: float = 60.0, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something non-empty."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control message did not arrive within {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A queue URL, or "<account>/<name>" path, with one more path segment names no queue:
    SendMessage is refused with NonExistentQueue and nothing lands, while the slashed URL sends.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-extraseg-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "extra-path-segment"})["QueueUrl"]

    def _drop_queue(address=url) -> None:
        try:
            sqs.delete_queue(QueueUrl=address)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _MISSING:
                raise

    ctx.on_cleanup(_drop_queue)
    exact = (_MISSING, "The specified queue does not exist.")

    got = _refusal(lambda: sqs.send_message(QueueUrl=url + "/inbound", MessageBody="refused one"))
    assert got == exact, f"the URL with an extra segment was answered {got!r}"
    got = _refusal(lambda: sqs.send_message(QueueUrl=f"{ctx.account}/{name}/inbound",
                                            MessageBody="refused two"))
    assert got == exact, f"the relative path with an extra segment was answered {got!r}"

    sent = sqs.send_message(QueueUrl=url + "/", MessageBody="accepted control")["MessageId"]
    latency, first = _latency(lambda: _bodies(sqs, url))
    assert [(m["MessageId"], m["Body"]) for m in first] == [(sent, "accepted control")], (
        f"the queue held {[(m['MessageId'], m['Body']) for m in first]!r}, only the control was sent"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=first[0]["ReceiptHandle"])

    late = _absent_for(lambda: _bodies(sqs, url), latency)
    assert late == [], f"refused sends surfaced later: {[m['Body'] for m in late]!r}"
    depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])
    assert depth["Attributes"]["ApproximateNumberOfMessages"] == "0", (
        f"the queue reports messages after the refusals: {depth['Attributes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
