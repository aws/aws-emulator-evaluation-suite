"""get-snapshot-block-with-token-held-past-snapshot-deletion-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-snapshot-block-with-token-held-past-snapshot-deletion-rejected"
GROUP = "data-plane"
SERVICES = ["ebs"]

_BLOCK_SIZE = 524288
_INDEX = 6


def _payload(seed: str) -> bytes:
    """One block of bytes: the SHA-512 of ``seed`` tiled to the block size."""
    unit = hashlib.sha512(seed.encode()).digest()
    return unit * (_BLOCK_SIZE // len(unit))


def _drop_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _wait_state(ec2, snapshot_id: str, want: str, budget_s: float = 300.0) -> None:
    """Poll DescribeSnapshots until ``want``; the error state fails at once."""
    deadline = time.monotonic() + budget_s
    while True:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == want:
            return
        if state == "error":
            raise AssertionError(f"snapshot reached 'error' while waiting for {want!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"snapshot still {state!r} after {budget_s}s, wanted {want!r}")
        time.sleep(2)


def _wait_gone(ec2, snapshot_id: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.describe_snapshots(SnapshotIds=[snapshot_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"DeleteSnapshot ran but the snapshot still described after {budget_s}s")
        time.sleep(2)


def _listed_tokens(ebs, snapshot_id: str, attempts: int = 8) -> dict:
    """{BlockIndex: BlockToken} once the block store serves the sealed snapshot."""
    for attempt in range(attempts):
        try:
            page = ebs.list_snapshot_blocks(SnapshotId=snapshot_id)
            return {b["BlockIndex"]: b["BlockToken"] for b in page["Blocks"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _refusal(call, attempts: int = 8) -> tuple:
    """(code, message, reason) of the first refusal ``call`` meets; it may serve briefly first."""
    served = 0
    for attempt in range(attempts):
        try:
            call()
            served += 1
        except ClientError as exc:
            return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                    exc.response.get("Reason"))
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError(f"the read was still served {served} time(s) after the snapshot was deleted")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A block token issued for a sealed snapshot reads its block back, and once the snapshot is
    deleted the same token is refused with ResourceNotFoundException naming that snapshot.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")

    snap = ebs.start_snapshot(
        VolumeSize=1,
        Description=ctx.unique_name("sim2real-ebs-heldtoken-"),
        Tags=[{"Key": "sim2real", "Value": "ebs-held-token"}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snap: _drop_snapshot(ec2, sid))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), (
        f"StartSnapshot returned an id of unexpected shape: {snap!r}")

    data = _payload(snap)
    ebs.put_snapshot_block(
        SnapshotId=snap, BlockIndex=_INDEX, BlockData=data, DataLength=len(data),
        Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=snap, ChangedBlocksCount=1)
    _wait_state(ec2, snap, "completed")

    tokens = _listed_tokens(ebs, snap)
    assert set(tokens) == {_INDEX}, f"the sealed snapshot listed blocks {sorted(tokens)!r}, not [{_INDEX}]"
    token = tokens[_INDEX]
    assert isinstance(token, str) and 0 < len(token) <= 256, (
        f"the listed block token is not a 1-256 character string: {type(token).__name__}"
        f" of length {len(token) if isinstance(token, str) else 'n/a'}")

    live = ebs.get_snapshot_block(SnapshotId=snap, BlockIndex=_INDEX, BlockToken=token)
    body = live["BlockData"].read()
    assert body == data, f"the live read served {len(body)} bytes that differ from the block written"

    ec2.delete_snapshot(SnapshotId=snap)
    _wait_gone(ec2, snap)

    got = _refusal(lambda: ebs.get_snapshot_block(SnapshotId=snap, BlockIndex=_INDEX, BlockToken=token))
    assert got == (
        "ResourceNotFoundException",
        f"The snapshot '{snap}' does not exist.",
        "SNAPSHOT_NOT_FOUND",
    ), f"reading with the held token after deletion was refused with {got!r}"

    # The block listing that issued the token is gone with the snapshot too.
    listed = _refusal(lambda: ebs.list_snapshot_blocks(SnapshotId=snap))
    assert listed == got, f"listing the deleted snapshot answered {listed!r}, the read answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
