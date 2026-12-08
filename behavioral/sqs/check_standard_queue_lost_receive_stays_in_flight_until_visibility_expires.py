"""standard-queue-lost-receive-stays-in-flight-until-visibility-expires."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-lost-receive-stays-in-flight-until-visibility-expires"
GROUP = "visibility"
SERVICES = ["sqs"]

_HIDE_S = 30
_ATTEMPT = "lost-response-attempt-1"


def _gone(fn, code: str):
    """Run the delete ``fn``; only the queue's own not-found code means it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != code:
            raise


def _receive(sqs, url, wait_s, **extra):
    return sqs.receive_message(
        QueueUrl=url, WaitTimeSeconds=wait_s, MaxNumberOfMessages=10,
        MessageSystemAttributeNames=["ApproximateReceiveCount"], **extra,
    ).get("Messages", [])


# timing:real-time — visibility: 30 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A standard-queue receive whose response the consumer never uses still counts as delivered:
    no retry, even one repeating the FIFO-only attempt id, returns the message until its
    visibility timeout lapses, and the redelivery carries receive count 2 and a new handle.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-lostrecv-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "lost-receive"})["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _gone(lambda: sqs.delete_queue(QueueUrl=u),
                                       "AWS.SimpleQueueService.NonExistentQueue"))

    body = f"lost-{name[-8:]}"
    sent = sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]

    first = []
    for _ in range(5):
        first = _receive(sqs, url, 1, VisibilityTimeout=_HIDE_S, ReceiveRequestAttemptId=_ATTEMPT)
        if first:
            break
    assert [m["MessageId"] for m in first] == [sent], (
        f"the first receive returned {[m.get('MessageId') for m in first]!r}, expected the sent one"
    )
    hidden_from = time.monotonic()
    assert first[0]["Attributes"]["ApproximateReceiveCount"] == "1", (
        f"first delivery had receive count {first[0]['Attributes']['ApproximateReceiveCount']!r}"
    )
    lost_handle = first[0]["ReceiptHandle"]

    # The consumer never saw that response; it retries with the same attempt id, then without.
    retry = _receive(sqs, url, 2, ReceiveRequestAttemptId=_ATTEMPT)
    plain = _receive(sqs, url, 2)
    retried_s = time.monotonic() - hidden_from
    assert retry == [], (
        f"a standard queue replayed {len(retry)} in-flight message(s) for a repeated attempt id, "
        f"{retried_s:.1f}s into a {_HIDE_S}s visibility timeout"
    )
    assert plain == [], (
        f"a plain retry returned {len(plain)} in-flight message(s), {retried_s:.1f}s into a "
        f"{_HIDE_S}s visibility timeout"
    )

    back = []
    deadline = hidden_from + _HIDE_S + 60
    while not back and time.monotonic() < deadline:
        back = _receive(sqs, url, 5)
    assert back, f"the undeleted message never became visible again within {_HIDE_S + 60}s"
    assert [m["MessageId"] for m in back] == [sent], (
        f"the redelivery returned {[m.get('MessageId') for m in back]!r}, expected only the sent one"
    )
    redelivered = back[0]
    assert redelivered["Body"] == body, f"the redelivered body was {redelivered['Body']!r}"
    assert redelivered["Attributes"]["ApproximateReceiveCount"] == "2", (
        f"the redelivery had receive count {redelivered['Attributes']['ApproximateReceiveCount']!r}; "
        f"the unused first delivery must count as a receive"
    )
    assert redelivered["ReceiptHandle"] != lost_handle, (
        "the redelivery reused the receipt handle of the earlier delivery"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=redelivered["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
