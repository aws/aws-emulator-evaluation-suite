"""publish-topic-past-slash-limit-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "publish-topic-past-slash-limit-rejected"
GROUP = "retained-messages"
SERVICES = ["iot"]

# Fixed, non-adjustable AWS IoT Core limit: at most seven forward slashes in a published topic.
_MAX_SLASHES = 7


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the call's ClientError; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the publish was accepted, answer {answer!r}")


def _clear(data, topic: str) -> None:
    """An empty retained publish removes the topic's retained message."""
    data.publish(topic=topic, qos=1, retain=True, payload=b"")


def _retained_topics(data, root: str) -> set[str]:
    """Every retained topic in the account under ``root``, across all pages."""
    found: set[str] = set()
    kwargs: dict = {}
    while True:
        page = data.list_retained_messages(**kwargs)
        found |= {t["topic"] for t in page.get("retainedTopics", []) if t["topic"].startswith(root)}
        token = page.get("nextToken")
        if not token:
            return found
        kwargs = {"nextToken": token}


def _retained(data, topic: str):
    """The retained message on ``topic``, or None while there is none."""
    try:
        return data.get_retained_message(topic=topic)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _poll(read, *, budget_s: float = 60.0):
    """read() until it returns something truthy, raising when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"nothing appeared within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An HTTPS retained publish to a topic with seven slashes is stored and served, while one with eight
    is refused with InvalidRequestException and its exact message and no retained message appears for it.

    Reference: https://docs.aws.amazon.com/general/latest/gr/iot-core.html
    """
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    root = ctx.unique_name("sim2real-slashes-")
    fits = root + "".join(f"/l{i}" for i in range(1, _MAX_SLASHES + 1))
    over = fits + "/extra"
    assert (fits.count("/"), over.count("/")) == (_MAX_SLASHES, _MAX_SLASHES + 1), (
        f"topics built with {fits.count('/')} and {over.count('/')} slashes"
    )
    body = f"reading for {root}".encode()

    data.publish(topic=fits, qos=1, retain=True, payload=body)
    ctx.on_cleanup(_teardown(lambda t=fits: _clear(data, t)))
    kept = _poll(lambda: _retained(data, fits))
    assert kept["topic"] == fits and kept["payload"] == body, (
        f"the seven-slash retained message came back as topic {kept['topic']!r}, payload {kept['payload']!r}"
    )

    try:
        code, message = _refusal(lambda: data.publish(topic=over, qos=1, retain=True, payload=body))
    except AssertionError:
        # The publish was accepted: clear the message it stored.
        ctx.on_cleanup(_teardown(lambda t=over: _clear(data, t)))
        raise
    assert (code, message) == (
        "InvalidRequestException",
        f"Topic can't contain more than {_MAX_SLASHES + 1} parts",
    ), (
        f"a publish to an eight-slash topic answered {code!r}: {message!r}"
    )

    try:
        stray = data.get_retained_message(topic=over)
    except ClientError as exc:
        read_back = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the refused eight-slash topic serves a retained message {stray!r}")
    assert read_back == ("ResourceNotFoundException", "Retained message not found"), (
        f"reading the refused eight-slash topic answered {read_back!r}"
    )

    listed = _poll(lambda: _retained_topics(data, root) or None)
    assert listed == {fits}, f"retained topics under the run's root are {sorted(listed)!r}, expected the seven-slash one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
