"""grok-sysloghost-sixth-use-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-sysloghost-sixth-use-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

_PER_PATTERN = 5
_OVER_MESSAGE = f"Pattern 'SYSLOGHOST' is used more than the allowed limit of {_PER_PATTERN} times"

# SYSLOGHOST accepts a host name or an address, IPv4 or IPv6.
_HOSTS = [
    "2001:db8:3333:4444:5555:6666:7777:8888",
    "192.0.2.41",
    "relay-a.example.net",
    "10.20.30.40",
    "2001:db8::17",
    "198.51.100.9",
]


def _uses(pattern: str, prefix: str, count: int) -> list[str]:
    return [f"%{{{pattern}:{prefix}{i}}}" for i in range(count)]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SYSLOGHOST may appear five times in one grok match, counted apart from IPORHOST; a sixth use
    is refused by TestTransformer and PutTransformer, and the refused transformer is not stored.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-sysh-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    five = " ".join(_uses("SYSLOGHOST", "host", _PER_PATTERN))
    # Five SYSLOGHOST plus five IPORHOST: each pattern's count is its own, so ten captures parse.
    mixed = " ".join(_uses("SYSLOGHOST", "host", _PER_PATTERN) + _uses("IPORHOST", "peer", _PER_PATTERN))
    peers = list(reversed(_HOSTS[:_PER_PATTERN]))
    tested = logs.test_transformer(
        transformerConfig=[{"grok": {"match": mixed}}],
        logEventMessages=[" ".join(_HOSTS[:_PER_PATTERN] + peers)],
    )["transformedLogs"]
    assert len(tested) == 1, f"one event was tested but {len(tested)} results came back: {tested!r}"
    parsed = json.loads(tested[0]["transformedEventMessage"])
    expected = {f"host{i}": _HOSTS[i] for i in range(_PER_PATTERN)}
    expected.update({f"peer{i}": peers[i] for i in range(_PER_PATTERN)})
    assert parsed == expected, f"the ten host captures should be {expected!r}, got {parsed!r}"

    six = [{"grok": {"match": " ".join(_uses("SYSLOGHOST", "host", _PER_PATTERN + 1))}}]
    got = _refusal(
        lambda: logs.test_transformer(transformerConfig=six, logEventMessages=[" ".join(_HOSTS)])
    )
    assert got == ("InvalidParameterException", _OVER_MESSAGE), (
        f"TestTransformer with six SYSLOGHOST uses: expected "
        f"('InvalidParameterException', {_OVER_MESSAGE!r}), got {got!r}"
    )

    got = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=six))
    assert got == ("InvalidParameterException", _OVER_MESSAGE), (
        f"PutTransformer with six SYSLOGHOST uses: expected "
        f"('InvalidParameterException', {_OVER_MESSAGE!r}), got {got!r}"
    )
    stored = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert stored == [], f"the refused transformer must not be stored, but GetTransformer has {stored!r}"

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=[{"grok": {"match": five}}])
    ctx.on_cleanup(
        _teardown(
            lambda: logs.delete_transformer(logGroupIdentifier=group), "ResourceNotFoundException"
        )
    )
    deadline = time.monotonic() + 60
    while True:
        stored = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
        if stored or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert stored == [{"grok": {"match": five}}], (
        f"GetTransformer should return the five-use SYSLOGHOST processor, got {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
