"""list-snapshot-blocks-unissued-page-token-rejected."""
from __future__ import annotations

import base64
import hashlib
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-snapshot-blocks-unissued-page-token-rejected"
GROUP = "data-plane"
# ec2 only observes the snapshot state and deletes the snapshot.
SERVICES = ["ebs"]

_BLOCK_BYTES = 524288
_VOLUME_GIB = 1
_INDEXES = (4, 11)
_STATE_WAIT_S = 240.0
_LIST_WAIT_S = 90.0
_TEARDOWN_WAIT_S = 120.0


def _digest(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _refusal(fn) -> tuple:
    """(code, message, reason, status) of the refusal ``fn`` draws; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message"),
            exc.response.get("Reason"),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _await_completed(ec2, snapshot_id: str) -> None:
    """Poll DescribeSnapshots until the snapshot is completed; `error` stops the wait."""
    limit = time.monotonic() + _STATE_WAIT_S
    state = None
    while time.monotonic() < limit:
        try:
            state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        except ClientError as exc:
            # A snapshot started through the direct APIs can take a moment to appear in EC2.
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise
            state = "not visible"
        if state == "completed":
            return
        assert state != "error", "the snapshot entered the error state instead of completed"
        time.sleep(2)
    raise AssertionError(f"the snapshot was still {state!r} after {_STATE_WAIT_S:.0f}s")


def _block_map(ebs, snapshot_id: str) -> dict:
    """{BlockIndex: BlockToken} over every page, retrying while the completed snapshot is not readable yet."""
    limit = time.monotonic() + _LIST_WAIT_S
    while True:
        try:
            found: dict = {}
            token = None
            while True:
                kwargs = {"SnapshotId": snapshot_id}
                if token:
                    kwargs["NextToken"] = token
                page = ebs.list_snapshot_blocks(**kwargs)
                for block in page["Blocks"]:
                    assert block["BlockIndex"] not in found, (
                        f"block {block['BlockIndex']} was listed twice in one listing"
                    )
                    found[block["BlockIndex"]] = block["BlockToken"]
                token = page.get("NextToken")
                if not token:
                    return found
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > limit:
                raise AssertionError(
                    f"the completed snapshot was still not listable after {_LIST_WAIT_S:.0f}s"
                ) from exc
            time.sleep(2)


def _discard(ebs, ec2, snapshot_id: str) -> None:
    """Seal the snapshot if it is still open, wait out pending, then delete it."""
    try:
        if ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"] == "pending":
            ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=0)
        limit = time.monotonic() + _TEARDOWN_WAIT_S
        while ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"] == "pending":
            if time.monotonic() > limit:
                raise AssertionError(f"snapshot still pending after {_TEARDOWN_WAIT_S:.0f}s")
            time.sleep(2)
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListSnapshotBlocks refuses a well-formed NextToken that no listing issued with ValidationException
    INVALID_PAGE_TOKEN and leaves the blocks listed and served. The blocks fit one page (MaxResults is
    at least 100), so it grades only that refusal, never that an issued token is accepted.

    Reference: https://docs.aws.amazon.com/ebs/latest/APIReference/API_ListSnapshotBlocks.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ebs-lsbtok-")
    payloads = {i: os.urandom(_BLOCK_BYTES) for i in _INDEXES}

    snapshot_id = ebs.start_snapshot(
        VolumeSize=_VOLUME_GIB, Description=label, Tags=[{"Key": "sim2real", "Value": label}]
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snapshot_id: _discard(ebs, ec2, sid))
    for index, data in payloads.items():
        ebs.put_snapshot_block(
            SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
            Checksum=_digest(data), ChecksumAlgorithm="SHA256",
        )
    ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=len(payloads))
    _await_completed(ec2, snapshot_id)

    before = _block_map(ebs, snapshot_id)
    assert sorted(before) == list(_INDEXES), (
        f"the listing without a token named blocks {sorted(before)!r}, expected {list(_INDEXES)!r}"
    )

    # A token that matches the modelled pattern but that no listing of this snapshot returned.
    forged = base64.b64encode(label.encode("ascii")).decode("ascii")
    code, message, reason, status = _refusal(
        lambda: ebs.list_snapshot_blocks(SnapshotId=snapshot_id, NextToken=forged)
    )
    got = (code, reason, status)
    want = ("ValidationException", "INVALID_PAGE_TOKEN", 400)
    assert got == want, f"an unissued page token drew {got!r}, expected {want!r}"
    assert message and message.startswith("The pagination token ") and message.endswith(" is invalid."), (
        f"the refusal message {message!r} does not name the pagination token as invalid"
    )

    after = _block_map(ebs, snapshot_id)
    assert sorted(after) == sorted(before), (
        f"after the refused page the snapshot listed {sorted(after)!r}, before it {sorted(before)!r}"
    )
    for index, data in payloads.items():
        served = ebs.get_snapshot_block(
            SnapshotId=snapshot_id, BlockIndex=index, BlockToken=after[index]
        )["BlockData"].read()
        assert served == data, (
            f"block {index} served {len(served)} bytes with sha256 {_digest(served)}, "
            f"expected the written {len(data)} bytes with sha256 {_digest(data)}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
