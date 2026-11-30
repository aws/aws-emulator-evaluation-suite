"""create-stream-zero-shard-count-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stream-zero-shard-count-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

#: A one-shard stream turns ACTIVE in well under a minute; the caps only stop a hung poll.
_SETTLE_CAP_S = 240.0
_POLL_S = 3.0
_NOT_FOUND = "ResourceNotFoundException"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that is accepted raises instead."""
    try:
        accepted = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {accepted!r}")


def _status(kinesis, name: str) -> str | None:
    """The stream's status, or None once Kinesis no longer knows the name."""
    try:
        return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return None
        raise


def _until(kinesis, name: str, done, what: str) -> str | None:
    deadline = time.monotonic() + _SETTLE_CAP_S
    while True:
        status = _status(kinesis, name)
        if done(status):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} never became {what}; last status {status!r}")
        time.sleep(_POLL_S)


def _drop_stream(kinesis, name: str) -> None:
    """Delete the stream once it has left CREATING, then wait until it is gone."""
    if _until(kinesis, name, lambda s: s != "CREATING", "settled") is None:
        return
    try:
        kinesis.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_FOUND:
            raise
    _until(kinesis, name, lambda s: s is None, "deleted")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStream refuses a ShardCount of 0 for a provisioned stream and creates nothing,
    while the same request with the minimum ShardCount of 1 yields a one-shard ACTIVE stream.
    """
    # The SDK refuses ShardCount 0 before sending, so this client lets the service judge it.
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    kinesis = ctx.client("kinesis")
    mode = {"StreamMode": "PROVISIONED"}
    labels = {"sim2real": CHECK}

    refused = ctx.unique_name("sim2real-kzero-")
    ctx.on_cleanup(lambda: _drop_stream(kinesis, refused))
    got = _refusal(
        lambda: raw.create_stream(
            StreamName=refused, ShardCount=0, StreamModeDetails=mode, Tags=labels
        )
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value '0' at 'shardCount' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    )
    assert got == want, f"CreateStream with ShardCount 0 answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: kinesis.describe_stream_summary(StreamName=refused))
    expected_absent = (_NOT_FOUND, f"Stream {refused} under account {ctx.account} not found.")
    assert absent == expected_absent, (
        f"the refused stream describes as {absent!r}, expected {expected_absent!r}"
    )

    control = ctx.unique_name("sim2real-kone-")
    raw.create_stream(StreamName=control, ShardCount=1, StreamModeDetails=mode, Tags=labels)
    ctx.on_cleanup(lambda: _drop_stream(kinesis, control))
    status = _until(kinesis, control, lambda s: s == "ACTIVE", "ACTIVE")
    assert status == "ACTIVE", f"the ShardCount 1 stream settled as {status!r}"

    summary = kinesis.describe_stream_summary(StreamName=control)["StreamDescriptionSummary"]
    shape = (summary["StreamModeDetails"]["StreamMode"], summary["OpenShardCount"])
    assert shape == ("PROVISIONED", 1), f"the control stream has (mode, open shards) {shape!r}"
    shards = kinesis.list_shards(StreamName=control)["Shards"]
    assert len(shards) == 1, f"ListShards returned {len(shards)} shards for a ShardCount of 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
