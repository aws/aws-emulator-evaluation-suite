"""get-snapshot-block-token-for-another-index-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-snapshot-block-token-for-another-index-rejected"
GROUP = "block-read-rejection"
SERVICES = ["ebs"]

_BLOCK = 524288  # the EBS direct API block size in bytes
_SNAPSHOT_ID = re.compile(r"snap-[0-9a-f]{8,17}")
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{1,256}")
_LOW, _HIGH = 3, 7


def _digest(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _remove_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap_s, left - 30.0))


def _await_completed(ctx, ec2, snapshot_id: str) -> None:
    """Poll EC2 until the sealed snapshot reports 'completed'."""
    end = _deadline(ctx, 240.0)
    state = None
    while time.monotonic() < end:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == "completed":
            return
        if state == "error":
            raise AssertionError("snapshot reached state 'error' after CompleteSnapshot")
        time.sleep(2)
    raise AssertionError(f"snapshot never reached 'completed'; last state {state!r}")


def _tokens(ctx, ebs, snapshot_id: str) -> dict[int, str]:
    """Index -> token from one ListSnapshotBlocks, polled until the sealed snapshot is served."""
    end = _deadline(ctx, 180.0)
    while True:
        try:
            listing = ebs.list_snapshot_blocks(SnapshotId=snapshot_id)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > end:
                raise
        time.sleep(2)
    tokens = {b["BlockIndex"]: b.get("BlockToken") for b in listing["Blocks"]}
    for index, token in tokens.items():
        assert isinstance(token, str) and _TOKEN.fullmatch(token), (
            f"block {index} was listed with BlockToken {token!r}, not a 1-256 character base64 token"
        )
    return tokens


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the read was served where a refusal was expected: {got!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A block token names one block: GetSnapshotBlock with a token ListSnapshotBlocks issued for
    another index is refused as an invalid token, while each token reads its own block.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/readsnapshots.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")

    snapshot_id = ebs.start_snapshot(
        VolumeSize=1,
        Tags=[{"Key": "sim2real", "Value": "ebs-token-other-index"}],
        Description=ctx.unique_name("sim2real-ebs-tokidx-"),
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snapshot_id: _remove_snapshot(ec2, sid))
    assert _SNAPSHOT_ID.fullmatch(snapshot_id), f"StartSnapshot returned SnapshotId {snapshot_id!r}"

    payload = {_LOW: b"\x5a" * _BLOCK, _HIGH: bytes(reversed(range(256))) * (_BLOCK // 256)}
    for index, data in payload.items():
        ebs.put_snapshot_block(
            SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
            Checksum=_digest(data), ChecksumAlgorithm="SHA256",
        )
    ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=len(payload))
    _await_completed(ctx, ec2, snapshot_id)

    tokens = _tokens(ctx, ebs, snapshot_id)
    assert sorted(tokens) == [_LOW, _HIGH], f"the snapshot lists indexes {sorted(tokens)!r}"
    assert tokens[_LOW] != tokens[_HIGH], "both blocks were listed with one and the same token"

    for index in (_LOW, _HIGH):
        body = ebs.get_snapshot_block(
            SnapshotId=snapshot_id, BlockIndex=index, BlockToken=tokens[index],
        )["BlockData"].read()
        assert body == payload[index], f"block {index} read under its own token differs from the write"

    borrowed = tokens[_HIGH]
    refused = _refusal(lambda: ebs.get_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=_LOW, BlockToken=borrowed,
    ))
    got = (refused.response["Error"]["Code"], refused.response["Error"].get("Message"))
    assert got == ("ValidationException", f"The block token {borrowed} is invalid."), (
        f"reading block {_LOW} with block {_HIGH}'s token answered {got!r}"
    )
    reason = refused.response.get("Reason")
    assert reason == "INVALID_BLOCK_TOKEN", f"the refusal carried Reason {reason!r}"
    status = refused.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"the refusal carried HTTP status {status!r}, expected 400"

    again = ebs.get_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=_HIGH, BlockToken=borrowed,
    )["BlockData"].read()
    assert again == payload[_HIGH], (
        f"after the refusal, block {_HIGH}'s token no longer reads block {_HIGH} intact"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
