"""list-streams-limit-outside-range-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-streams-limit-outside-range-rejected"
GROUP = "stream-listing"
SERVICES = ["kinesis"]


def _drop_stream(kinesis, name: str):
    """Teardown deleting the stream; only its own not-found answer counts as already gone."""

    def drop() -> None:
        try:
            kinesis.delete_stream(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return drop


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _names_with_limit(kinesis, limit: int) -> list:
    """Every stream name ListStreams returns at page size ``limit``, following NextToken."""
    names: list = []
    page = kinesis.list_streams(Limit=limit)
    for _ in range(50):
        names.extend(page["StreamNames"])
        if not page["HasMoreStreams"]:
            return names
        page = kinesis.list_streams(NextToken=page["NextToken"])
    raise AssertionError(f"ListStreams was still paging after 50 pages; {len(names)} names seen")


def _ready_shards(kinesis, name: str) -> list:
    """The stream's shards once ListShards serves it; an ACTIVE stream can briefly read as absent."""
    attempt = 0
    while True:
        try:
            return kinesis.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt >= 9:
                raise
        time.sleep(min(2 ** attempt, 8))
        attempt += 1


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStreams accepts a Limit of 1 and of 10000 and lists the stream just created, and refuses
    0 and 10001 with the range bound each one breaks."""
    kinesis = ctx.client("kinesis")
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    stream = ctx.unique_name("sim2real-lslimit-")

    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}
    )
    ctx.on_cleanup(_drop_stream(kinesis, stream))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    _ready_shards(kinesis, stream)

    single = kinesis.list_streams(Limit=1)["StreamNames"]
    assert len(single) == 1, f"Limit=1 returned {len(single)} stream names, expected exactly 1"
    widest = _names_with_limit(kinesis, 10000)
    assert stream in widest, f"Limit=10000 listing ({len(widest)} names) omits the stream created"

    for limit, bound in ((0, "greater than or equal to 1"), (10001, "less than or equal to 10000")):
        got = _refusal(lambda n=limit: unchecked.list_streams(Limit=n))
        want = ("ValidationException", f"1 validation error detected: Value '{limit}' at 'limit' "
                f"failed to satisfy constraint: Member must have value {bound}")
        assert got == want, f"ListStreams Limit={limit}: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
