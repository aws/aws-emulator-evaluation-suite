"""completed-read-set-upload-refuses-second-completion-and-new-part."""
from __future__ import annotations

import gzip
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "completed-read-set-upload-refuses-second-completion-and-new-part"
GROUP = "data-plane"
SERVICES = ["omics"]

_FASTQ = b"@probe-frag-1\nCCGTTAGACA\n+\nGGGGHHHHII\n"
_DIGITS_ID = re.compile(r"^[0-9]{10,36}$")
_SHA256_B64 = re.compile(r"^[A-Za-z0-9+/]{43}=$")


def _refused_with(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _ignoring_not_found(undo):
    """Cleanup wrapper: ResourceNotFoundException means already gone, every other error raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _remove_read_set(omics, store_id: str, read_set_id: str) -> None:
    """Delete one read set and wait until its metadata is gone or DELETED, so its store can be deleted."""
    out = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id])
    bad = [e for e in out.get("errors", []) if e.get("code") != "ResourceNotFoundException"]
    if bad:
        raise AssertionError(f"BatchDeleteReadSet could not delete the read set: {bad!r}")
    stop = time.monotonic() + 300
    while True:
        try:
            status = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"read set still {status!r} after its delete was accepted")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a multipart read-set upload is completed it is closed: a second completion and a new part
    upload under its id are both refused, the store holds only the one read set the first completion
    made, and that read set serves the uploaded bytes.
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-seqstore-closed-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_ignoring_not_found(lambda: omics.delete_sequence_store(id=store_id)))
    assert _DIGITS_ID.match(store_id), f"the new sequence store's id is {store_id!r}, expected 10-36 digits"

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id,
        sourceFileType="FASTQ",
        subjectId="probe-subject-3",
        sampleId="probe-sample-3",
        name=ctx.unique_name("sim2real-readset-closed-"),
        tags={"sim2real": CHECK},
    )["uploadId"]
    pending = {"upload": True}

    def _abort_unless_completed() -> None:
        if pending["upload"]:
            omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)

    ctx.on_cleanup(_ignoring_not_found(_abort_unless_completed))
    assert _DIGITS_ID.match(upload_id), f"the new upload's id is {upload_id!r}, expected 10-36 digits"

    data = gzip.compress(_FASTQ, mtime=0)
    parts = [
        {
            "partNumber": 1,
            "partSource": "SOURCE1",
            "checksum": omics.upload_read_set_part(
                sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1, payload=data
            )["checksum"],
        }
    ]
    assert _SHA256_B64.match(parts[0]["checksum"]), (
        f"the part checksum has {len(parts[0]['checksum'])} characters, expected a 44-character base64 digest"
    )
    listed = [
        u["uploadId"] for u in omics.list_multipart_read_set_uploads(sequenceStoreId=store_id).get("uploads", [])
    ]
    assert listed == [upload_id], (
        f"before completion the store lists {len(listed)} open uploads, expected the one created"
    )

    first = omics.complete_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id, parts=parts)
    read_set_id = first["readSetId"]
    pending["upload"] = False
    ctx.on_cleanup(lambda: _remove_read_set(omics, store_id, read_set_id))
    assert _DIGITS_ID.match(read_set_id), f"the completion's read set id is {read_set_id!r}, expected 10-36 digits"

    still_open = [
        u["uploadId"] for u in omics.list_multipart_read_set_uploads(sequenceStoreId=store_id).get("uploads", [])
    ]
    assert not still_open, f"after completion the store still lists {len(still_open)} open uploads, expected none"

    again = _refused_with(
        lambda: omics.complete_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id, parts=parts)
    )
    closed = (
        "ResourceNotFoundException",
        "The specified upload does not exist. The upload ID may be invalid, or the upload may have been"
        " aborted or completed.",
    )
    assert again == closed, f"a second completion of the upload gave {again!r}, expected {closed!r}"

    extra = _refused_with(
        lambda: omics.upload_read_set_part(
            sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=2, payload=data
        )
    )
    assert extra == closed, f"a part upload under the completed upload gave {extra!r}, expected {closed!r}"

    left = ctx.time_left()
    _budget_s = 600 if left is None else min(600, max(30, left - 120))
    stop = time.monotonic() + _budget_s
    while True:
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        if meta["status"] != "PROCESSING_UPLOAD" or time.monotonic() > stop:
            break
        time.sleep(2)
    assert meta["status"] == "ACTIVE", f"the read set ended {meta['status']!r}, expected 'ACTIVE'"

    in_store = [r["id"] for r in omics.list_read_sets(sequenceStoreId=store_id)["readSets"]]
    assert in_store == [read_set_id], f"the store lists {len(in_store)} read sets, expected exactly the one completed"
    served = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, partNumber=1)["payload"].read()
    assert served == data, f"GetReadSet served {len(served)} bytes that differ from the {len(data)} uploaded"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
