"""grok-iso8601-second-out-of-range-and-twenty-first-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-iso8601-second-out-of-range-and-twenty-first-rejected"
GROUP = "transformer-grok"
SERVICES = ["logs"]

# Seconds in every documented form: one or two digits up to 60, then an optional
# decimal point or colon followed by fractional digits.
SECONDS = [
    "00", "7", "60", "59.25", "30:125", "09", "45.000001", "12:5", "1", "58",
    "33.3", "20:0", "05", "60.5", "41", "6:75", "17.08", "29", "50:999", "3",
]


def _seconds_match(count: int) -> str:
    return "|".join(f"%{{ISO8601_SECOND:s{i:02d}}}" for i in range(count))


def _failure(call):
    """(code, message) of the refusal ``call`` raises; an accepted call is a failure."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, it returned {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """ISO8601_SECOND captures 0-60 with optional fractional digits, refuses 61 as a second, and a
    twenty-first use is refused by PutTransformer without leaving a transformer on the group.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    single = [{"grok": {"match": "sec=%{ISO8601_SECOND:sec}"}}]

    edge = logs.test_transformer(transformerConfig=single, logEventMessages=["sec=60"])
    edge_fields = json.loads(edge["transformedLogs"][0]["transformedEventMessage"])
    assert edge_fields == {"sec": "60"}, f"sec=60 parsed as {edge_fields!r}"

    past = _failure(lambda: logs.test_transformer(transformerConfig=single,
                                                  logEventMessages=["sec=61"]))
    assert past == ("InvalidParameterException",
                    "Grok pattern was unable to capture any fields"), (
        f"sec=61, one past the largest second, gave {past!r}"
    )

    group = ctx.unique_name("sim2real-grok-second-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _cleanup(name=group) -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_cleanup)

    over = _failure(lambda: logs.put_transformer(
        logGroupIdentifier=group,
        transformerConfig=[{"grok": {"match": _seconds_match(21)}}]))
    assert over == ("InvalidParameterException",
                    "Grok parser supports a maximum of 20 patterns"), (
        f"twenty-one ISO8601_SECOND uses gave {over!r}"
    )
    empty = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert not empty, f"the refused put left a transformer on the group: {empty!r}"

    twenty = [{"grok": {"match": _seconds_match(20)}}]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=twenty)
    stored = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert stored == twenty, f"the twenty-use transformer read back as {stored!r}"

    parsed = logs.test_transformer(transformerConfig=stored,
                                   logEventMessages=["|".join(SECONDS)])
    fields = json.loads(parsed["transformedLogs"][0]["transformedEventMessage"])
    expected = {f"s{i:02d}": v for i, v in enumerate(SECONDS)}
    assert fields == expected, f"twenty second captures gave {fields!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
