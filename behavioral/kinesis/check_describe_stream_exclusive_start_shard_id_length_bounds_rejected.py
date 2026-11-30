"""describe-stream-exclusive-start-shard-id-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-stream-exclusive-start-shard-id-length-bounds-rejected"
GROUP = "shard-listing"
SERVICES = ["kinesis"]


def _refused(call) -> tuple[str, str]:
    """Run ``call`` and hand back the refusal's code and message; success is a failure."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call answered {out!r}")


def _remove(kin, stream: str) -> None:
    """Delete ``stream`` and block until DescribeStream no longer finds it."""
    try:
        kin.delete_stream(StreamName=stream)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


def _shards_page(kin, stream: str, **extra) -> list[str]:
    """The shard ids one DescribeStream page returns once the stream is ACTIVE."""
    give_up = time.monotonic() + 180
    while True:
        try:
            desc = kin.describe_stream(StreamName=stream, **extra)["StreamDescription"]
        except ClientError as exc:
            # A stream that has just been created may not be visible yet.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            desc = {"StreamStatus": "UNKNOWN", "Shards": []}
        if desc["StreamStatus"] == "ACTIVE":
            return [s["ShardId"] for s in desc["Shards"]]
        if time.monotonic() > give_up:
            raise AssertionError(f"stream status {desc['StreamStatus']!r} after 180s, not ACTIVE")
        time.sleep(3)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeStream pages shards after an ExclusiveStartShardId of 1 to 128 characters
    and refuses an empty or a 129-character one with a ValidationException.
    """
    kin = ctx.client("kinesis", config=Config(parameter_validation=False))
    stream = ctx.unique_name("sim2real-dss-")

    kin.create_stream(
        StreamName=stream,
        ShardCount=2,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda s=stream: _remove(kin, s))

    all_ids = sorted(_shards_page(kin, stream))
    assert len(all_ids) == 2, f"expected two shards, DescribeStream listed {all_ids!r}"

    tail = _shards_page(kin, stream, ExclusiveStartShardId=all_ids[0])
    assert tail == [all_ids[1]], f"after {all_ids[0]!r} the page held {tail!r}"

    # One character is the shortest id accepted; "0" sorts before every shard id.
    shortest = _shards_page(kin, stream, ExclusiveStartShardId="0")
    assert sorted(shortest) == all_ids, f"after '0' the page held {shortest!r}"

    # 128 characters is the longest id accepted; "z" sorts after every shard id.
    longest = _shards_page(kin, stream, ExclusiveStartShardId="z" * 128)
    assert longest == [], f"after a 128-character id the page held {longest!r}"

    blank = _refused(lambda: kin.describe_stream(StreamName=stream, ExclusiveStartShardId=""))
    assert blank == (
        "ValidationException",
        "2 validation errors detected: Value '' at 'exclusiveStartShardId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+; "
        "Value '' at 'exclusiveStartShardId' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty ExclusiveStartShardId answered {blank!r}"

    oversized = "9" * 129
    over = _refused(
        lambda: kin.describe_stream(StreamName=stream, ExclusiveStartShardId=oversized)
    )
    assert over == (
        "ValidationException",
        f"1 validation error detected: Value '{oversized}' at 'exclusiveStartShardId' failed to "
        "satisfy constraint: Member must have length less than or equal to 128",
    ), f"a 129-character ExclusiveStartShardId answered {over!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
