"""complete-snapshot-unsupported-aggregation-method-rejected."""
from __future__ import annotations

import base64
import hashlib
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-snapshot-unsupported-aggregation-method-rejected"
GROUP = "checksums"
SERVICES = ["ebs"]

_BLOCK_BYTES = 524288
_UNSUPPORTED_METHOD = "TREE"


def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _expect_refused(send):
    """The refused call's (code, message, Reason); an accepted call raises instead."""
    try:
        reply = send()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response.get("Reason"))
    raise AssertionError(f"expected a refusal, the service accepted it: {reply!r}")


def _delete(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _settled_state(ctx, ec2, snapshot_id: str) -> str:
    remaining = ctx.time_left()
    poll_cap = 600.0 if remaining is None else min(600.0, max(30.0, remaining - 60.0))
    stop = time.monotonic() + poll_cap
    seen = None
    while time.monotonic() < stop:
        seen = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if seen != "pending":
            return seen
        time.sleep(2)
    raise AssertionError(f"snapshot did not settle; still {seen!r}")


def _blocks_once_visible(ctx, ebs, snapshot_id: str, **extra) -> dict:
    """ListSnapshotBlocks, polled while the sealed snapshot is not yet visible to the block API."""
    left = ctx.time_left()
    span = 300.0 if left is None else min(300.0, max(30.0, left - 30.0))
    until = time.monotonic() + span
    while True:
        try:
            return ebs.list_snapshot_blocks(SnapshotId=snapshot_id, **extra)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > until:
                raise
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CompleteSnapshot with an aggregation method other than LINEAR is refused with
    ValidationException and leaves the snapshot pending; the same request with LINEAR seals it.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-ebs-aggm-")

    snapshot_id = ebs.start_snapshot(
        VolumeSize=1, Description=label, Tags=[{"Key": "sim2real", "Value": label}]
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snapshot_id: _delete(ec2, sid))

    payload = os.urandom(_BLOCK_BYTES)
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=3, BlockData=payload, DataLength=_BLOCK_BYTES,
        Checksum=_encode(_sha(payload)), ChecksumAlgorithm="SHA256",
    )
    aggregate = _encode(_sha(_sha(payload)))

    code, message, reason = _expect_refused(lambda: ebs.complete_snapshot(
        SnapshotId=snapshot_id, ChangedBlocksCount=1, Checksum=aggregate,
        ChecksumAlgorithm="SHA256", ChecksumAggregationMethod=_UNSUPPORTED_METHOD,
    ))
    wanted = (
        f"1 validation error detected: Value '{_UNSUPPORTED_METHOD}' at "
        "'checksumAggregationMethod' failed to satisfy constraint: "
        "Member must satisfy enum value set: [LINEAR]"
    )
    assert (code, message, reason) == ("ValidationException", wanted, None), (
        f"aggregation method {_UNSUPPORTED_METHOD!r} answered {code!r} {message!r} {reason!r}"
    )

    state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
    assert state == "pending", f"the refused completion left the snapshot {state!r}"

    sealed = ebs.complete_snapshot(
        SnapshotId=snapshot_id, ChangedBlocksCount=1, Checksum=aggregate,
        ChecksumAlgorithm="SHA256", ChecksumAggregationMethod="LINEAR",
    )
    assert sealed["Status"] in ("pending", "completed"), (
        f"the LINEAR completion answered {sealed['Status']!r}"
    )
    final = _settled_state(ctx, ec2, snapshot_id)
    assert final == "completed", f"the LINEAR completion left the snapshot {final!r}"

    blocks = _blocks_once_visible(ctx, ebs, snapshot_id).get("Blocks", [])
    assert [b["BlockIndex"] for b in blocks] == [3], (
        f"sealed snapshot lists {[b['BlockIndex'] for b in blocks]!r}, expected only block 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
