"""put-record-explicit-hash-key-off-pattern-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-explicit-hash-key-off-pattern-rejected"
GROUP = "record-routing"
SERVICES = ["kinesis"]


def _denial(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; returning normally fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the write was expected to be refused but returned {reply!r}")


def _retire(kin, stream: str) -> None:
    """Delete the stream, then wait for it to disappear; any error but not-found raises."""
    try:
        kin.delete_stream(StreamName=stream)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


def _await_active(kin, stream: str) -> str:
    """Poll until the stream is ACTIVE and return its single shard id."""
    stop = time.monotonic() + 180
    while True:
        status = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
        if status == "ACTIVE":
            try:
                shards = kin.list_shards(StreamName=stream)["Shards"]
            except ClientError as exc:
                # ListShards can lag DescribeStreamSummary on a stream that just turned ACTIVE.
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                shards = []
            if shards:
                assert len(shards) == 1, f"a 1-shard stream listed {len(shards)} shards"
                return shards[0]["ShardId"]
        if time.monotonic() > stop:
            raise AssertionError(f"stream {status!r} with no listed shard after 180s")
        time.sleep(3)


def _drain(kin, stream: str, shard: str) -> list[bytes]:
    """Every record payload in the shard from TRIM_HORIZON to the tip, once one has arrived."""
    it = kin.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    payloads: list[bytes] = []
    for _ in range(30):
        page = kin.get_records(ShardIterator=it, Limit=100)
        payloads.extend(r["Data"] for r in page["Records"])
        if payloads and not page["Records"] and page.get("MillisBehindLatest") == 0:
            return payloads
        it = page["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"the shard was not read to its tip in 30 pages; saw {payloads!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """PutRecord refuses an ExplicitHashKey that is not a plain decimal integer (a leading zero,
    a sign, a letter) and writes nothing, while its canonical decimal neighbour is stored.
    """
    kin = ctx.client("kinesis", config=Config(parameter_validation=False))
    stream = ctx.unique_name("sim2real-ehk-")

    kin.create_stream(
        StreamName=stream,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda s=stream: _retire(kin, s))
    shard = _await_active(kin, stream)

    for bad in ("0042", "+42", "42x"):
        answer = _denial(
            lambda k=bad: kin.put_record(
                StreamName=stream, Data=f"refused {k}".encode(), PartitionKey="p",
                ExplicitHashKey=k,
            )
        )
        assert answer == (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'explicitHashKey' failed to "
            "satisfy constraint: Member must satisfy regular expression pattern: "
            "^(0|([1-9]\\d{0,38}))$",
        ), f"ExplicitHashKey {bad!r} answered {answer!r}"

    stored = kin.put_record(
        StreamName=stream, Data=b"accepted 42", PartitionKey="p", ExplicitHashKey="42"
    )
    assert stored["ShardId"] == shard, f"hash key 42 landed on {stored['ShardId']!r}"

    seen = _drain(kin, stream, shard)
    assert seen == [b"accepted 42"], f"the shard holds {seen!r}, expected only the accepted record"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
