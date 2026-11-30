"""test-transformer-grok-quotedstring-unwraps-quoted-value."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-transformer-grok-quotedstring-unwraps-quoted-value"
GROUP = "transformation"
SERVICES = ["logs"]

_PATTERN = "%{QUOTEDSTRING:msg}"
_NO_CAPTURE = "Grok pattern was unable to capture any fields"


def _parse(logs, message: str) -> dict:
    """The fields the QUOTEDSTRING grok processor extracts from one event."""
    out = logs.test_transformer(
        transformerConfig=[{"grok": {"match": _PATTERN}}], logEventMessages=[message]
    )["transformedLogs"]
    assert len(out) == 1, f"one event sent, {len(out)} transformed record(s) came back: {out!r}"
    assert out[0]["eventMessage"] == message, (
        f"the record's original message is {out[0]['eventMessage']!r}, expected {message!r}"
    )
    return json.loads(out[0]["transformedEventMessage"])


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """QUOTEDSTRING captures a double- or single-quoted message without its quotes, keeps an
    escaped-quote value whole, and a message with no leading quote captures nothing.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")

    double = _parse(logs, '"Hello, world!"')
    assert double == {"msg": "Hello, world!"}, (
        f"a double-quoted message parsed to {double!r}, expected the text inside the quotes"
    )

    single = _parse(logs, "'Jane Doe signed in'")
    assert single == {"msg": "Jane Doe signed in"}, (
        f"a single-quoted message parsed to {single!r}, expected the text inside the quotes"
    )

    escaped_message = '"path \\"C:\\" ok"'
    escaped = _parse(logs, escaped_message)
    assert escaped == {"msg": escaped_message}, (
        f"a quoted message holding escaped quotes parsed to {escaped!r}, "
        f"expected the whole quoted value {escaped_message!r}"
    )

    got = _refusal(lambda: logs.test_transformer(
        transformerConfig=[{"grok": {"match": _PATTERN}}],
        logEventMessages=["Hello, world!"],
    ))
    assert got == ("InvalidParameterException", _NO_CAPTURE), (
        f"an unquoted message under QUOTEDSTRING answered {got!r}, "
        f"expected ('InvalidParameterException', {_NO_CAPTURE!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
