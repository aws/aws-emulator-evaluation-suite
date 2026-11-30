"""grok-datestamp-shares-twenty-pattern-cap-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-datestamp-shares-twenty-pattern-cap-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

_CAP = 20
_CAP_MESSAGE = f"Grok parser supports a maximum of {_CAP} patterns"
_NO_CAPTURE = "Grok pattern was unable to capture any fields"


def _stamps(count: int) -> list[str]:
    """Day-month-year stamps; even ones separate date and time with a space, odd ones a hyphen."""
    return [
        f"{i + 1:02d}-03-2025{' ' if i % 2 == 0 else '-'}{i:02d}:15:{(i * 3) % 60:02d}"
        for i in range(count)
    ]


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
    """DATESTAMP parses a day-month-year date joined to a time by a space or a hyphen, and its uses
    count toward the grok processor's cap of twenty patterns, shared with BASE10NUM.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-dstamp-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    stamps = _stamps(_CAP)
    at_cap = " ".join(f"%{{DATESTAMP:at{i:02d}}}" for i in range(_CAP))
    tested = logs.test_transformer(
        transformerConfig=[{"grok": {"match": at_cap}}], logEventMessages=[" ".join(stamps)]
    )["transformedLogs"]
    assert len(tested) == 1, f"one event was tested but {len(tested)} results came back: {tested!r}"
    parsed = json.loads(tested[0]["transformedEventMessage"])
    expected = {f"at{i:02d}": stamps[i] for i in range(_CAP)}
    assert parsed == expected, f"twenty DATESTAMP captures should be {expected!r}, got {parsed!r}"

    # A year-first date is not a DATESTAMP; its day-first neighbour above is.
    single = [{"grok": {"match": "%{DATESTAMP:at}"}}]
    got = _refusal(
        lambda: logs.test_transformer(transformerConfig=single, logEventMessages=["2025-03-01 00:15:00"])
    )
    assert got == ("InvalidParameterException", _NO_CAPTURE), (
        f"a year-first date under DATESTAMP: expected ('InvalidParameterException', "
        f"{_NO_CAPTURE!r}), got {got!r}"
    )

    # Ten DATESTAMP and eleven BASE10NUM: each is under the cap alone, together they pass it.
    mixed = [
        {
            "grok": {
                "match": " ".join(
                    [f"%{{DATESTAMP:at{i:02d}}}" for i in range(10)]
                    + [f"%{{BASE10NUM:num{i:02d}}}" for i in range(11)]
                )
            }
        }
    ]
    mixed_event = " ".join(stamps[:10] + [str(i) for i in range(11)])
    got = _refusal(lambda: logs.test_transformer(transformerConfig=mixed, logEventMessages=[mixed_event]))
    assert got == ("InvalidParameterException", _CAP_MESSAGE), (
        f"ten DATESTAMP plus eleven BASE10NUM: expected ('InvalidParameterException', "
        f"{_CAP_MESSAGE!r}), got {got!r}"
    )

    got = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=mixed))
    assert got == ("InvalidParameterException", _CAP_MESSAGE), (
        f"PutTransformer with twenty-one patterns: expected ('InvalidParameterException', "
        f"{_CAP_MESSAGE!r}), got {got!r}"
    )
    stored = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert stored == [], f"the refused transformer must not be stored, but GetTransformer has {stored!r}"

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=[{"grok": {"match": at_cap}}])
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
    assert stored == [{"grok": {"match": at_cap}}], (
        f"GetTransformer should return the twenty-pattern DATESTAMP processor, got {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
