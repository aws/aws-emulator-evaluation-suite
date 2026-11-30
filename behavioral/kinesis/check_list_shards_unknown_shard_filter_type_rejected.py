"""list-shards-unknown-shard-filter-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-shards-unknown-shard-filter-type-rejected"
GROUP = "shard-listing"
SERVICES = ["kinesis"]

# Codes a stream answers for a short while after it first reports ACTIVE.
WARMING = {"ResourceNotFoundException", "ResourceInUseException"}

# The enum as the refusal names it, in the order AWS lists it.
FILTER_TYPES = (
    "[FROM_TIMESTAMP, AT_TIMESTAMP, AT_TRIM_HORIZON, AT_LATEST, FROM_TRIM_HORIZON, AFTER_SHARD_ID]"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


def _drop_stream(kin, name: str) -> None:
    """Delete the stream once it leaves CREATING, then wait until it is gone."""
    for attempt in range(8):
        try:
            kin.delete_stream(StreamName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _shard_ids(kin, name: str, filter_type: str) -> list[str]:
    """Every shard id ListShards returns for ``filter_type``, following NextToken."""
    ids: list[str] = []
    page = kin.list_shards(StreamName=name, ShardFilter={"Type": filter_type})
    while True:
        ids.extend(s["ShardId"] for s in page["Shards"])
        token = page.get("NextToken")
        if not token:
            return ids
        page = kin.list_shards(NextToken=token)


def _await_addressable(kin, name: str, budget_s: float = 60.0) -> list[dict]:
    """The stream's shards, polled until a stream just reported ACTIVE answers ListShards."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return kin.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in WARMING or time.monotonic() > deadline:
                raise
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """ListShards refuses a ShardFilter type outside its enum, even a lower-cased valid one,
    while the upper-case type lists every open shard of the stream.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-shardflt-")
    kin.create_stream(
        StreamName=name, ShardCount=2,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    _await_addressable(kin, name)
    summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    assert summary["OpenShardCount"] == 2, f"OpenShardCount is {summary['OpenShardCount']!r}, not 2"

    latest = _shard_ids(kin, name, "AT_LATEST")
    assert len(latest) == 2 and len(set(latest)) == 2, (
        f"AT_LATEST listed {latest!r}, expected the stream's two distinct open shards"
    )

    got = _refusal(lambda: kin.list_shards(StreamName=name, ShardFilter={"Type": "at_latest"}))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'at_latest' at 'shardFilter.type' failed to satisfy "
        f"constraint: Member must satisfy enum value set: {FILTER_TYPES}",
    )
    assert got == want, f"ShardFilter type 'at_latest' answered {got!r}, expected {want!r}"

    horizon = _shard_ids(kin, name, "FROM_TRIM_HORIZON")
    assert sorted(horizon) == sorted(latest), (
        f"FROM_TRIM_HORIZON listed {horizon!r}; with no resharding it must equal AT_LATEST's "
        f"{latest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
