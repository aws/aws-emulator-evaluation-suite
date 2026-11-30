"""list-shards-next-token-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-shards-next-token-length-bounds-rejected"
GROUP = "pagination"
SERVICES = ["kinesis"]

_TOKEN_MAX = 1048576


def _refusal(call):
    """The (code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {str(out)[:300]!r}")


def _stream_remover(kinesis, name):
    """Delete stream ``name`` and wait until it is gone; only not-found counts as already gone."""

    def remove() -> None:
        try:
            kinesis.delete_stream(StreamName=name)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
        )

    return remove


def _short(got):
    """A refusal with its message clipped at both ends, for a readable failure."""
    code, msg = got
    msg = msg or ""
    return code, len(msg), msg[:160], msg[-160:]


def _first_page(kinesis, name):
    """ListShards' one-shard first page, waiting out a not-found while a new stream propagates."""
    for attempt in range(9):
        try:
            return kinesis.list_shards(StreamName=name, MaxResults=1)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(min(2 ** attempt, 8))
    return kinesis.list_shards(StreamName=name, MaxResults=1)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListShards refuses a NextToken longer than 1048576 characters or empty, while the token it
    issued itself pages through the stream's shards exactly once each.
    """
    kinesis = ctx.client("kinesis")
    # The SDK checks minimum lengths itself; the empty token has to reach the service to be graded.
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-lsn-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=2,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_stream_remover(kinesis, name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    over = "T" * (_TOKEN_MAX + 1)
    got = _refusal(lambda: kinesis.list_shards(NextToken=over))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'nextToken' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_TOKEN_MAX}",
    )
    assert got == want, f"a {_TOKEN_MAX + 1}-character token gave {_short(got)!r}"

    got = _refusal(lambda: raw.list_shards(NextToken=""))
    want = (
        "ValidationException",
        "1 validation error detected: Value '' at 'nextToken' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty token gave {_short(got)!r}, expected {want!r}"

    first = _first_page(kinesis, name)
    assert len(first["Shards"]) == 1, f"MaxResults=1 returned {len(first['Shards'])} shard(s)"
    token = first.get("NextToken")
    assert token, "a one-shard page of a two-shard stream carried no NextToken"
    assert 1 <= len(token) <= _TOKEN_MAX, f"the issued token is {len(token)} characters long"
    second = kinesis.list_shards(NextToken=token, MaxResults=1)
    paged = [s["ShardId"] for s in first["Shards"] + second["Shards"]]

    described = kinesis.describe_stream(StreamName=name)["StreamDescription"]["Shards"]
    want_ids = sorted(s["ShardId"] for s in described)
    assert sorted(paged) == want_ids and len(set(paged)) == len(paged), (
        f"paging with the issued token gave {paged!r}, expected each of {want_ids!r} once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
