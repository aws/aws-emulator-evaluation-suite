"""publish-topic-over-256-utf8-bytes-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "publish-topic-over-256-utf8-bytes-rejected"
GROUP = "retained-messages"
SERVICES = ["iot"]

# Fixed, non-adjustable AWS IoT Core limit on a published topic, measured in UTF-8 bytes.
_TOPIC_BYTES = 256
# Two bytes in UTF-8, so a topic at the byte limit holds far fewer than 256 characters.
_WIDE = "é"


def _teardown(undo, *gone: str):
    """Run ``undo()`` at cleanup; any ClientError other than the ``gone`` codes raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _error_of(fn) -> tuple[str, str]:
    """The code and message ``fn()`` was refused with; raises if it succeeded."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _topic_of(root: str, size: int) -> str:
    """``root/`` padded with two-byte characters, then ASCII, to exactly ``size`` UTF-8 bytes."""
    head = root + "/"
    room = size - len(head.encode())
    return head + _WIDE * (room // 2) + "x" * (room % 2)


def _wait_retained(data, topic: str, *, budget_s: float = 60.0) -> dict:
    """GetRetainedMessage until the topic has one; raises on any other error or at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return data.get_retained_message(topic=topic)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"no retained message on the {len(topic.encode())}-byte topic in {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Publish limits a topic to 256 UTF-8 bytes: a 256-byte multibyte topic is retained and served,
    a 257-byte one is refused with InvalidRequestException and nothing is stored under it."""
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    root = ctx.unique_name("sim2real-topicbytes-")
    at_limit = _topic_of(root, _TOPIC_BYTES)
    past_limit = _topic_of(root, _TOPIC_BYTES + 1)
    sizes = [(len(t), len(t.encode())) for t in (at_limit, past_limit)]
    assert sizes[0][1] == _TOPIC_BYTES and sizes[1][1] == _TOPIC_BYTES + 1 and sizes[1][0] < _TOPIC_BYTES, (
        f"(characters, bytes) of the two topics are {sizes!r}"
    )
    payload = f"sample from {root}".encode()

    data.publish(topic=at_limit, qos=1, retain=True, payload=payload)
    ctx.on_cleanup(_teardown(lambda t=at_limit: data.publish(topic=t, qos=1, retain=True, payload=b"")))
    served = _wait_retained(data, at_limit)
    assert (served["topic"], served["payload"]) == (at_limit, payload), (
        f"the 256-byte topic served {len(served['topic'].encode())} topic bytes and payload {served['payload']!r}"
    )

    try:
        refused = _error_of(lambda: data.publish(topic=past_limit, qos=1, retain=True, payload=payload))
    except AssertionError:
        # The publish was accepted: clear the message it stored.
        ctx.on_cleanup(_teardown(lambda t=past_limit: data.publish(topic=t, qos=1, retain=True, payload=b"")))
        raise
    assert refused == ("InvalidRequestException", f"Topic can't contain more than {_TOPIC_BYTES} bytes"), (
        f"a {_TOPIC_BYTES + 1}-byte topic of {sizes[1][0]} characters answered {refused!r}"
    )

    read_back = _error_of(lambda: data.get_retained_message(topic=past_limit))
    # The read side takes the longer topic and finds nothing stored under it.
    assert read_back == ("ResourceNotFoundException", "Retained message not found"), (
        f"reading the refused topic answered {read_back!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
