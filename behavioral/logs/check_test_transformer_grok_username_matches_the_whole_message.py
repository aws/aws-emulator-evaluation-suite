"""test-transformer-grok-username-matches-the-whole-message."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-transformer-grok-username-matches-the-whole-message"
GROUP = "transformation"
SERVICES = ["logs"]

_NO_CAPTURE = "Grok pattern was unable to capture any fields"
_ACCOUNT_NAME = "user123.name-TEST"


def _fields(records: list, number: int) -> dict:
    """The parsed fields of the transformed record carrying ``eventNumber`` ``number``."""
    match = [r for r in records if r["eventNumber"] == number]
    assert len(match) == 1, f"expected one record numbered {number}, got {records!r}"
    return json.loads(match[0]["transformedEventMessage"])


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
    """USERNAME and its USER alias capture letters, digits, dots, underscores and hyphens, but
    only across the whole message: one event with an '@' refuses the batch it is sent in.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    messages = [_ACCOUNT_NAME, "jane_doe-01"]

    for pattern in ("%{USERNAME:name}", "%{USER:name}"):
        records = logs.test_transformer(
            transformerConfig=[{"grok": {"match": pattern}}], logEventMessages=messages
        )["transformedLogs"]
        assert len(records) == 2, f"{pattern} on two events returned {len(records)} records"
        for number, message in enumerate(messages, start=1):
            fields = _fields(records, number)
            assert fields == {"name": message}, (
                f"{pattern} parsed event {number} ({message!r}) to {fields!r}, "
                "expected the whole message captured"
            )

    got = _refusal(lambda: logs.test_transformer(
        transformerConfig=[{"grok": {"match": "%{USERNAME:name}"}}],
        logEventMessages=[_ACCOUNT_NAME, "jane@example.com"],
    ))
    assert got == ("InvalidParameterException", _NO_CAPTURE), (
        f"a batch holding an '@' message under USERNAME answered {got!r}, "
        f"expected ('InvalidParameterException', {_NO_CAPTURE!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
