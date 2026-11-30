"""provisioned-stream-created-without-a-shard-count-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provisioned-stream-created-without-a-shard-count-rejected"
GROUP = "rejected-configuration"
SERVICES = ["kinesis"]

_ACTIVE_DEADLINE_S = 120


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStream declaring PROVISIONED mode with no ShardCount is refused InvalidArgumentException
    and creates no stream, while the same create with ShardCount 1 yields one open shard: a
    provisioned stream's capacity is never guessed for the caller.
    """
    kin = ctx.client("kinesis")
    bad = ctx.unique_name("sim2real-kin-prov-")
    # Registered in case a target wrongly accepts the create.
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=bad, EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    want = ("InvalidArgumentException",
            "ShardCount cannot be null when creating stream in PROVISIONED StreamMode")
    got = _error(lambda: kin.create_stream(StreamName=bad,
                                           StreamModeDetails={"StreamMode": "PROVISIONED"}))
    assert got == want, f"CreateStream PROVISIONED without ShardCount returned {got!r}, expected {want!r}"
    absent = ("ResourceNotFoundException", f"Stream {bad} under account {ctx.account} not found.")
    got = _error(lambda: kin.describe_stream_summary(StreamName=bad))
    assert got == absent, f"the refused stream describes as {got!r}, expected {absent!r}"

    ok = ctx.unique_name("sim2real-kin-prov-")
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=ok, EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kin.create_stream(StreamName=ok, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"})
    kin.add_tags_to_stream(StreamName=ok, Tags={"sim2real-check": CHECK})
    summary = _await_active(kin, ok)
    got = (summary["StreamModeDetails"]["StreamMode"], summary["OpenShardCount"])
    assert got == ("PROVISIONED", 1), f"the control stream describes (mode, open shards) {got!r}"
    shards = _await_shards(kin, ok)
    assert len(shards) == 1, f"ListShards lists {len(shards)} shards for ShardCount 1"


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


def _await_active(kin, name: str) -> dict:
    """Poll DescribeStreamSummary until the stream is ACTIVE; raise at the deadline."""
    deadline = time.monotonic() + _ACTIVE_DEADLINE_S
    while True:
        summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() >= deadline:
            raise AssertionError(f"stream not ACTIVE within {_ACTIVE_DEADLINE_S}s: "
                                 f"{summary['StreamStatus']!r}")
        time.sleep(2.0)


def _await_shards(kin, name: str, timeout_s: float = 120) -> list:
    """Poll ListShards past the brief window where an ACTIVE stream still answers ResourceInUseException."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            shards = kin.list_shards(StreamName=name)["Shards"]
            if shards:
                return shards
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceInUseException", "ResourceNotFoundException"):
                raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"ListShards for {name} never addressable within {timeout_s}s")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
