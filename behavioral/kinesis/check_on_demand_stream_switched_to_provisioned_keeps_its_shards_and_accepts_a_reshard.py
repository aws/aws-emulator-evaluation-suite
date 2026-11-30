"""on-demand-stream-switched-to-provisioned-keeps-its-shards-and-accepts-a-reshard."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "on-demand-stream-switched-to-provisioned-keeps-its-shards-and-accepts-a-reshard"
GROUP = "rejected-configuration"
SERVICES = ["kinesis"]

#: Bound on a mode switch or a UNIFORM_SCALING reshard settling back to ACTIVE.
_SETTLE_DEADLINE_S = 420


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An ON_DEMAND stream switched to PROVISIONED keeps exactly the open shards it had, and
    UpdateShardCount, which the ON_DEMAND stream refuses, then doubles them: taking manual control
    of capacity starts from the shards the service had provisioned.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kin-switch-")
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kin.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                     Tags={"sim2real-check": CHECK})
    before = _settled(kin, name, "ON_DEMAND")
    shards_before = _open_shards(kin, name)
    assert len(shards_before) == before["OpenShardCount"], (
        f"ListShards lists {len(shards_before)} open shards, the summary {before['OpenShardCount']}"
    )
    refused = ("ValidationException",
               f"Request is invalid. Stream {name} under account {ctx.account} is in On-Demand mode.")
    got = _error(lambda: kin.update_shard_count(StreamName=name, TargetShardCount=len(shards_before) * 2,
                                                ScalingType="UNIFORM_SCALING"))
    assert got == refused, f"UpdateShardCount on the ON_DEMAND stream returned {got!r}"

    kin.update_stream_mode(StreamARN=before["StreamARN"],
                           StreamModeDetails={"StreamMode": "PROVISIONED"})
    after = _settled(kin, name, "PROVISIONED")
    shards_after = _open_shards(kin, name)
    assert shards_after == shards_before, (
        f"the mode switch changed the open shards: {len(shards_before)} before, "
        f"{len(shards_after)} after, same ids and ranges {shards_after == shards_before}"
    )
    assert after["OpenShardCount"] == len(shards_before), (
        f"after the switch OpenShardCount is {after['OpenShardCount']}, expected {len(shards_before)}"
    )

    target = len(shards_before) * 2
    resp = kin.update_shard_count(StreamName=name, TargetShardCount=target,
                                  ScalingType="UNIFORM_SCALING")
    got = (resp["CurrentShardCount"], resp["TargetShardCount"])
    assert got == (len(shards_before), target), f"UpdateShardCount answered {got!r}"
    resharded = _settled(kin, name, "PROVISIONED")
    assert resharded["OpenShardCount"] == target, (
        f"after the reshard OpenShardCount is {resharded['OpenShardCount']}, expected {target}"
    )
    shards_resharded = _shards_converge_to(kin, name, target)
    assert len(shards_resharded) == target, (
        f"ListShards converged to {len(shards_resharded)} open shards, "
        f"DescribeStreamSummary's OpenShardCount says {target}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call succeeded where AWS refuses it")


def _settled(kin, name: str, mode: str) -> dict:
    """Poll until the stream is ACTIVE in `mode` and ListShards answers; raise at the deadline."""
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    last = None
    while True:
        summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        last = (summary["StreamStatus"], summary["StreamModeDetails"]["StreamMode"])
        if last == ("ACTIVE", mode):
            try:
                kin.list_shards(StreamName=name)
                return summary
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceInUseException":
                    raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"stream not ACTIVE in {mode} within {_SETTLE_DEADLINE_S}s: {last!r}")
        time.sleep(3.0)


def _open_shards(kin, name: str) -> list:
    """(ShardId, start hash, end hash) of every open shard, sorted, following NextToken."""
    shards, kwargs = [], {"StreamName": name, "ShardFilter": {"Type": "AT_LATEST"}}
    while True:
        page = kin.list_shards(**kwargs)
        shards += [(s["ShardId"], s["HashKeyRange"]["StartingHashKey"],
                    s["HashKeyRange"]["EndingHashKey"]) for s in page["Shards"]]
        if not page.get("NextToken"):
            return sorted(shards)
        kwargs = {"NextToken": page["NextToken"]}


def _shards_converge_to(kin, name: str, target: int, timeout_s: float = 60.0) -> list:
    """Poll ListShards to `target` open shards: it can lag DescribeStreamSummary's
    OpenShardCount for a moment right after a reshard settles the stream back to ACTIVE."""
    deadline = time.monotonic() + timeout_s
    shards = _open_shards(kin, name)
    while len(shards) != target:
        if time.monotonic() >= deadline:
            return shards
        time.sleep(2.0)
        shards = _open_shards(kin, name)
    return shards


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
