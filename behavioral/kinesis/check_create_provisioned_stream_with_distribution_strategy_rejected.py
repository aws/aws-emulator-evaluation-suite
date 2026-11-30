"""create-provisioned-stream-with-distribution-strategy-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-provisioned-stream-with-distribution-strategy-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

#: A one-shard stream turns ACTIVE in well under a minute; the caps only stop a hung poll.
_SETTLE_CAP_S = 240.0
_POLL_S = 3.0
_NOT_FOUND = "ResourceNotFoundException"
_REFUSED = (
    "InvalidArgumentException",
    "RecordDistributionStrategy can only be set for On-Demand streams",
)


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
    """CreateStream for a provisioned stream refuses any RecordDistributionStrategy, even the
    USER_PARTITION_KEY default; without it the stream creates and reports no strategy at all.
    """
    kinesis = ctx.client("kinesis")
    mode = {"StreamMode": "PROVISIONED"}
    labels = {"sim2real": CHECK}

    for strategy in ("AUTO", "USER_PARTITION_KEY"):
        refused = ctx.unique_name("sim2real-kdist-")
        ctx.on_cleanup(lambda name=refused: _drop_stream(kinesis, name))
        got = _refusal(
            lambda name=refused, value=strategy: kinesis.create_stream(
                StreamName=name, ShardCount=1, StreamModeDetails=mode, Tags=labels,
                RecordDistributionStrategy=value,
            )
        )
        assert got == _REFUSED, (
            f"CreateStream PROVISIONED with {strategy} answered {got!r}, expected {_REFUSED!r}"
        )
        absent = _refusal(lambda name=refused: kinesis.describe_stream_summary(StreamName=name))
        expected_absent = (_NOT_FOUND, f"Stream {refused} under account {ctx.account} not found.")
        assert absent == expected_absent, (
            f"the stream refused with {strategy} describes as {absent!r}, "
            f"expected {expected_absent!r}"
        )

    control = ctx.unique_name("sim2real-kplain-")
    kinesis.create_stream(StreamName=control, ShardCount=1, StreamModeDetails=mode, Tags=labels)
    ctx.on_cleanup(lambda: _drop_stream(kinesis, control))
    status = _until(kinesis, control, lambda s: s == "ACTIVE", "ACTIVE")
    assert status == "ACTIVE", f"the stream created without a strategy settled as {status!r}"

    summary = kinesis.describe_stream_summary(StreamName=control)["StreamDescriptionSummary"]
    shape = (
        summary["StreamModeDetails"]["StreamMode"],
        summary.get("RecordDistributionStrategy"),
        summary["OpenShardCount"],
    )
    assert shape == ("PROVISIONED", None, 1), (
        f"the control stream has (mode, distribution, open shards) {shape!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
