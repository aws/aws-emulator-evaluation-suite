"""list-shards-after-shard-id-filter-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-shards-after-shard-id-filter-length-bounds-rejected"
GROUP = "shard-listing"
SERVICES = ["kinesis"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_stream(kin, name: str) -> None:
    """Delete the stream and wait until it no longer exists; only not-found means gone."""
    try:
        kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


def _until_active(kin, name: str) -> None:
    deadline = time.monotonic() + 180
    while True:
        status = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {status!r} after 180s, never ACTIVE")
        time.sleep(3)


def _listed_shards(kin, name: str) -> list[str]:
    """Shard ids of the stream, polled until both shards of a fresh ACTIVE stream are listed."""
    deadline = time.monotonic() + 60
    while True:
        try:
            ids = [s["ShardId"] for s in kin.list_shards(StreamName=name)["Shards"]]
        except ClientError as exc:
            # A just-ACTIVE stream can briefly be unknown to ListShards.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            ids = []
        if len(ids) == 2:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"a 2-shard stream listed {ids!r} after 60s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListShards with an AFTER_SHARD_ID filter lists the shards after a 1..128-character id
    and refuses a ShardFilter.ShardId that is empty or 129 characters long.
    """
    kin = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-lsf-")

    kin.create_stream(
        StreamName=name,
        ShardCount=2,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    _until_active(kin, name)

    every = _listed_shards(kin, name)
    first, second = sorted(every)

    after_first = kin.list_shards(
        StreamName=name, ShardFilter={"Type": "AFTER_SHARD_ID", "ShardId": first}
    )["Shards"]
    got = [s["ShardId"] for s in after_first]
    assert got == [second], f"shards after {first!r} were {got!r}, expected [{second!r}]"

    # A 128-character id sorts after every real shard id, so nothing follows it.
    at_limit = "z" * 128
    beyond = kin.list_shards(
        StreamName=name, ShardFilter={"Type": "AFTER_SHARD_ID", "ShardId": at_limit}
    )["Shards"]
    assert beyond == [], f"a 128-character filter id listed {[s['ShardId'] for s in beyond]!r}"

    empty = _refusal(
        lambda: kin.list_shards(
            StreamName=name, ShardFilter={"Type": "AFTER_SHARD_ID", "ShardId": ""}
        )
    )
    assert empty == (
        "ValidationException",
        "2 validation errors detected: Value '' at 'shardFilter.shardId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+; "
        "Value '' at 'shardFilter.shardId' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty ShardFilter.ShardId answered {empty!r}"

    too_long = "z" * 129
    long_answer = _refusal(
        lambda: kin.list_shards(
            StreamName=name, ShardFilter={"Type": "AFTER_SHARD_ID", "ShardId": too_long}
        )
    )
    assert long_answer == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'shardFilter.shardId' failed to "
        "satisfy constraint: Member must have length less than or equal to 128",
    ), (
        f"a 129-character ShardFilter.ShardId answered {long_answer!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
