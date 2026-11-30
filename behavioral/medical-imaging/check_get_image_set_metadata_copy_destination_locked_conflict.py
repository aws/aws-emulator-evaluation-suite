"""get-image-set-metadata-copy-destination-locked-conflict."""
from __future__ import annotations

import gzip
import json
import struct
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-image-set-metadata-copy-destination-locked-conflict"
GROUP = "data-plane"
SERVICES = ["medical-imaging"]

_LONG_VRS = {"OB", "OW", "UN", "SQ", "UT"}
_SECONDARY_CAPTURE = "1.2.840.10008.5.1.4.1.1.7"
_EXPLICIT_LITTLE_ENDIAN = "1.2.840.10008.1.2.1"


def _element(tag: tuple, vr: str, raw: bytes) -> bytes:
    """One explicit-VR little-endian data element, padded to an even length."""
    if len(raw) % 2:
        raw += b"\x00" if vr in ("UI", "OB") else b" "
    head = struct.pack("<HH", *tag) + vr.encode()
    if vr in _LONG_VRS:
        return head + b"\x00\x00" + struct.pack("<I", len(raw)) + raw
    return head + struct.pack("<H", len(raw)) + raw


def _uid() -> str:
    return "2.25." + str(uuid.uuid4().int)


def _part10(study: str, series: str, sop: str, patient: str, name: str) -> bytes:
    """A single-frame 8x8 MONOCHROME2 secondary-capture instance as DICOM Part 10 bytes."""
    meta = b"".join(
        _element(*item)
        for item in (
            ((2, 1), "OB", b"\x00\x01"),
            ((2, 2), "UI", _SECONDARY_CAPTURE.encode()),
            ((2, 3), "UI", sop.encode()),
            ((2, 0x10), "UI", _EXPLICIT_LITTLE_ENDIAN.encode()),
            ((2, 0x12), "UI", b"2.25.1"),
        )
    )
    side = 8
    body = b"".join(
        _element(*item)
        for item in (
            ((8, 0x16), "UI", _SECONDARY_CAPTURE.encode()),
            ((8, 0x18), "UI", sop.encode()),
            ((8, 0x60), "CS", b"OT"),
            ((0x10, 0x10), "PN", name.encode()),
            ((0x10, 0x20), "LO", patient.encode()),
            ((0x20, 0x0D), "UI", study.encode()),
            ((0x20, 0x0E), "UI", series.encode()),
            ((0x20, 0x13), "IS", b"1"),
            ((0x28, 0x02), "US", struct.pack("<H", 1)),
            ((0x28, 0x04), "CS", b"MONOCHROME2"),
            ((0x28, 0x10), "US", struct.pack("<H", side)),
            ((0x28, 0x11), "US", struct.pack("<H", side)),
            ((0x28, 0x100), "US", struct.pack("<H", 8)),
            ((0x28, 0x101), "US", struct.pack("<H", 8)),
            ((0x28, 0x102), "US", struct.pack("<H", 7)),
            ((0x28, 0x103), "US", struct.pack("<H", 0)),
            ((0x7FE0, 0x10), "OB", bytes(range(side * side))),
        )
    )
    group_length = _element((2, 0), "UL", struct.pack("<I", len(meta)))
    return bytes(128) + b"DICM" + group_length + meta + body


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what: str, budget_s: float = 600.0):
    """Re-read until ``done(value)``, bounded by ``budget_s`` and the check's remaining time."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 90.0, 15.0))
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _set_state(mi, store: str, image_set: str):
    try:
        return mi.get_image_set(datastoreId=store, imageSetId=image_set)["imageSetState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_image_set(ctx, mi, store: str, image_set: str) -> None:
    """Delete an image set once it is no longer LOCKED, then wait until reads stop finding it."""
    if _poll(ctx, lambda: _set_state(mi, store, image_set), lambda s: s != "LOCKED",
             "image set unlocked before delete", 240.0) is None:
        return
    for attempt in range(6):
        try:
            mi.delete_image_set(datastoreId=store, imageSetId=image_set)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # a set that just settled can still answer busy for a moment
            if code != "ConflictException" or attempt == 5:
                raise
        time.sleep(2 * 2 ** attempt)
    _poll(ctx, lambda: _set_state(mi, store, image_set), lambda s: s is None,
          "image set gone after delete", 120.0)


def _drop_datastore(mi, store: str) -> None:
    """DeleteDatastore, waiting out its image sets' deletion and its low request rate."""
    for attempt in range(10):
        try:
            mi.delete_datastore(datastoreId=store)
            return
        except ClientError as exc:
            # the throttling answer names two codes in one header: "ThrottlingException, ..."
            code = exc.response["Error"]["Code"].split(",")[0].strip()
            if code == "ResourceNotFoundException":
                return
            if code not in ("ConflictException", "ThrottlingException") or attempt == 9:
                raise
        time.sleep(min(3 * 2 ** attempt, 60))


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"objects left behind in the bucket: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _imported_image_set(ctx, mi, patient: str, name: str) -> tuple:
    """A new datastore holding one image set imported from a Part 10 file: (store, image set)."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    store = mi.create_datastore(datastoreName=ctx.unique_name())["datastoreId"]
    ctx.on_cleanup(lambda sid=store: _drop_datastore(mi, sid))

    bucket = ctx.unique_name()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    role = ctx.unique_name()
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "medical-imaging.amazonaws.com"}}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust)
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/dicom/*"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/report/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="import-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="import-access"), "NoSuchEntity"))

    study = _uid()
    s3.put_object(Bucket=bucket, Key="dicom/one.dcm",
                  Body=_part10(study, _uid(), _uid(), patient, name))
    _poll(ctx, lambda: mi.get_datastore(datastoreId=store)["datastoreProperties"]["datastoreStatus"],
          lambda s: s == "ACTIVE", "datastore ACTIVE", 300.0)

    job_id = None
    for attempt in range(10):
        try:
            job_id = mi.start_dicom_import_job(
                datastoreId=store, dataAccessRoleArn=role_arn, clientToken=uuid.uuid4().hex,
                inputS3Uri=f"s3://{bucket}/dicom/", outputS3Uri=f"s3://{bucket}/report/",
            )["jobId"]
            break
        except ClientError as exc:
            # a role created moments ago is refused until IAM has propagated it
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))

    def job_status():
        return mi.get_dicom_import_job(datastoreId=store, jobId=job_id)["jobProperties"]["jobStatus"]

    terminal = ("COMPLETED", "FAILED")
    ctx.on_cleanup(lambda: _poll(ctx, job_status, lambda s: s in terminal, "import job terminal", 600.0))
    status = _poll(ctx, job_status, lambda s: s in terminal, "import job terminal", 600.0)
    assert status == "COMPLETED", f"the import job ended {status!r}, expected 'COMPLETED'"

    criteria = {"filters": [{"operator": "EQUAL", "values": [{"DICOMStudyInstanceUID": study}]}]}
    found = mi.search_image_sets(datastoreId=store, searchCriteria=criteria)["imageSetsMetadataSummaries"]
    assert len(found) == 1, f"the imported study maps to {len(found)} image sets, expected 1"
    image_set = found[0]["imageSetId"]
    ctx.on_cleanup(lambda sid=image_set: _drop_image_set(ctx, mi, store, sid))
    return store, image_set


def _metadata(mi, store: str, image_set: str, **kw) -> dict:
    blob = mi.get_image_set_metadata(datastoreId=store, imageSetId=image_set, **kw)
    return json.loads(gzip.decompress(blob["imageSetMetadataBlob"].read()))


def _metadata_or_refusal(mi, store: str, image_set: str):
    """The decompressed metadata a read returns, or the ``(code, message)`` it is refused with."""
    try:
        return _metadata(mi, store, image_set)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetImageSetMetadata on a CopyImageSet destination is refused with a ConflictException while the
    destination still reads LOCKED; once the copy settles ACTIVE the same read returns the source's patient.
    """
    mi = ctx.client("medical-imaging")
    patient = ctx.unique_name("pid-")
    store, image_set = _imported_image_set(ctx, mi, patient, "Locked^Read")

    copied = mi.copy_image_set(
        datastoreId=store, sourceImageSetId=image_set,
        copyImageSetInformation={"sourceImageSet": {"latestVersionId": "1"}},
    )
    target = copied["destinationImageSetProperties"]["imageSetId"]
    ctx.on_cleanup(lambda sid=target: _drop_image_set(ctx, mi, store, sid))

    # The copy settles in the background, so this read may land before or after the destination
    # leaves LOCKED. A destination never returns to LOCKED, so a LOCKED read taken just after
    # it proves the destination was LOCKED when the read was answered.
    early = _metadata_or_refusal(mi, store, target)
    after = mi.get_image_set(datastoreId=store, imageSetId=target)["imageSetState"]
    refused = ("ConflictException", "Requested ImageSet is not in ACTIVE state.")
    if after == "LOCKED" or isinstance(early, tuple):
        assert early == refused, (
            f"reading the copy destination (read {after!r} just after) gave {early!r}, expected {refused!r}"
        )
    else:
        early_patient = early["Patient"]["DICOM"].get("PatientID")
        assert early_patient == patient, (
            f"the copy destination answered with PatientID {early_patient!r}, expected {patient!r}"
        )

    done = _poll(ctx, lambda: mi.get_image_set(datastoreId=store, imageSetId=target),
                 lambda p: p["imageSetState"] != "LOCKED", "copy destination settled")
    assert (done["imageSetState"], done["imageSetWorkflowStatus"]) == ("ACTIVE", "COPIED"), (
        f"the copy destination ended {done['imageSetState']!r} {done['imageSetWorkflowStatus']!r}"
    )
    got_patient = _metadata(mi, store, target)["Patient"]["DICOM"].get("PatientID")
    assert got_patient == patient, f"the settled copy carries PatientID {got_patient!r}, expected {patient!r}"
    source_patient = _metadata(mi, store, image_set)["Patient"]["DICOM"].get("PatientID")
    assert source_patient == patient, f"the source now carries PatientID {source_patient!r}, expected {patient!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
