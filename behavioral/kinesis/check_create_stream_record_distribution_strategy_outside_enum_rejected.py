"""create-stream-record-distribution-strategy-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stream-record-distribution-strategy-outside-enum-rejected"
GROUP = "stream-creation"
SERVICES = ["kinesis"]


def _rejection(attempt) -> tuple[str, str]:
    """The error code and message ``attempt`` fails with; an accepted attempt raises."""
    try:
        body = attempt()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateStream was expected to be refused but answered {body!r}")


def _gone(kin, stream: str) -> None:
    """Delete ``stream`` if it exists and wait out its deletion; other errors propagate."""
    try:
        kin.delete_stream(StreamName=stream)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


def _summary_when_active(kin, stream: str) -> dict:
    limit = time.monotonic() + 180
    while True:
        try:
            summary = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            summary = {"StreamStatus": "NOT_VISIBLE"}
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > limit:
            raise AssertionError(f"stream {summary['StreamStatus']!r} after 180s, never ACTIVE")
        time.sleep(3)


def _names_once_listed(kin, own: str) -> set[str]:
    """Every stream name ListStreams reports, polled until ``own`` is among them."""
    until = time.monotonic() + 60
    while True:
        names: set[str] = set()
        for page in kin.get_paginator("list_streams").paginate():
            names.update(page["StreamNames"])
        if own in names:
            return names
        if time.monotonic() > until:
            raise AssertionError("the control stream never appeared in ListStreams within 60s")
        time.sleep(3)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStream refuses a RecordDistributionStrategy that is neither AUTO nor
    USER_PARTITION_KEY and creates no stream, while the same request without it succeeds.
    """
    kin = ctx.client("kinesis", config=Config(parameter_validation=False))
    refused_name = ctx.unique_name("sim2real-rds-")
    control_name = ctx.unique_name("sim2real-rds-")
    request = {
        "ShardCount": 1,
        "StreamModeDetails": {"StreamMode": "PROVISIONED"},
        "Tags": {"sim2real": CHECK},
    }

    # Registered first: if the refused request is wrongly accepted, its stream is still removed.
    ctx.on_cleanup(lambda s=refused_name: _gone(kin, s))
    got = _rejection(
        lambda: kin.create_stream(
            StreamName=refused_name, RecordDistributionStrategy="ROUND_ROBIN", **request
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'ROUND_ROBIN' at 'recordDistributionStrategy' "
        "failed to satisfy constraint: Member must satisfy enum value set: "
        "[AUTO, USER_PARTITION_KEY]",
    ), f"RecordDistributionStrategy 'ROUND_ROBIN' answered {got!r}"

    kin.create_stream(StreamName=control_name, **request)
    ctx.on_cleanup(lambda s=control_name: _gone(kin, s))
    summary = _summary_when_active(kin, control_name)

    assert summary["StreamModeDetails"] == {"StreamMode": "PROVISIONED"}, (
        f"the control stream's mode is {summary['StreamModeDetails']!r}"
    )
    assert summary["OpenShardCount"] == 1, (
        f"the control stream has {summary['OpenShardCount']!r} open shards, expected 1"
    )

    listed = _names_once_listed(kin, control_name)
    assert refused_name not in listed, "ListStreams shows a stream for the refused request"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
