"""get-image-set-unreached-version-not-found-rejected."""
from __future__ import annotations

import json
import struct
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-image-set-unreached-version-not-found-rejected"
GROUP = "image-sets"
SERVICES = ["medical-imaging"]

STORE_WAIT_S = 900.0
IMPORT_WAIT_S = 600.0
INDEX_WAIT_S = 120.0
TEARDOWN_WAIT_S = 300.0
_ABSENT = "Requested ImageSet resource or its version does not exist."


def _bounded(ctx, wanted: float) -> float:
    """``wanted`` seconds, cut to what the runner still allows the check."""
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _element(group: int, element: int, vr: str, payload: bytes) -> bytes:
    """One explicit-VR little-endian data element, padded to even length."""
    if len(payload) & 1:
        payload += b"\0" if vr == "UI" else b" "
    head = struct.pack("<HH", group, element) + vr.encode()
    if vr in {"OB", "OW", "SQ", "UN", "UT"}:
        return head + b"\0\0" + struct.pack("<I", len(payload)) + payload
    return head + struct.pack("<H", len(payload)) + payload


def _part10(study: str, series: str, instance: str, patient: str, name: bytes) -> bytes:
    """A 2x2 8-bit monochrome secondary-capture instance in DICOM Part 10 form."""
    sop_class = b"1.2.840.10008.5.1.4.1.1.7"
    meta = (
        _element(0x0002, 0x0001, "OB", b"\0\1")
        + _element(0x0002, 0x0002, "UI", sop_class)
        + _element(0x0002, 0x0003, "UI", instance.encode())
        + _element(0x0002, 0x0010, "UI", b"1.2.840.10008.1.2.1")
    )
    group_length = _element(0x0002, 0x0000, "UL", struct.pack("<I", len(meta)))
    u16 = lambda v: struct.pack("<H", v)  # noqa: E731
    body = b"".join(
        [
            _element(0x0008, 0x0016, "UI", sop_class),
            _element(0x0008, 0x0018, "UI", instance.encode()),
            _element(0x0008, 0x0060, "CS", b"OT"),
            _element(0x0010, 0x0010, "PN", name),
            _element(0x0010, 0x0020, "LO", patient.encode()),
            _element(0x0020, 0x000D, "UI", study.encode()),
            _element(0x0020, 0x000E, "UI", series.encode()),
            _element(0x0020, 0x0013, "IS", b"1"),
            _element(0x0028, 0x0002, "US", u16(1)),
            _element(0x0028, 0x0004, "CS", b"MONOCHROME2"),
            _element(0x0028, 0x0010, "US", u16(2)),
            _element(0x0028, 0x0011, "US", u16(2)),
            _element(0x0028, 0x0100, "US", u16(8)),
            _element(0x0028, 0x0101, "US", u16(8)),
            _element(0x0028, 0x0102, "US", u16(7)),
            _element(0x0028, 0x0103, "US", u16(0)),
            _element(0x7FE0, 0x0010, "OB", bytes([10, 60, 120, 240])),
        ]
    )
    return bytes(128) + b"DICM" + group_length + meta + body


def _uid() -> str:
    return "2.25." + str(uuid.uuid4().int)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _drop_store(ctx, mi, store_id: str) -> None:
    """Delete the data store once its image sets are gone, then wait for DELETED."""
    delay, status = 5.0, None
    # DeleteDatastore has a low request rate, and answers Conflict until its image sets are gone.
    for attempt in range(10):
        try:
            mi.delete_datastore(datastoreId=store_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in {"ConflictException", "ThrottlingException"} or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 120.0)
    deadline = time.monotonic() + _bounded(ctx, TEARDOWN_WAIT_S)
    while time.monotonic() < deadline:
        try:
            status = mi.get_datastore(datastoreId=store_id)["datastoreProperties"]["datastoreStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"data store still {status!r} when the teardown budget ran out")


def _drop_image_set(ctx, mi, store_id: str, image_set_id: str) -> None:
    """Wait out any lock, delete the image set, and wait until it reads as gone."""
    deadline = time.monotonic() + _bounded(ctx, TEARDOWN_WAIT_S)
    deleted = False
    while time.monotonic() < deadline:
        try:
            props = mi.get_image_set(datastoreId=store_id, imageSetId=image_set_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if props["imageSetState"] == "DELETED":
            return
        if props["imageSetState"] == "ACTIVE" and not deleted:
            mi.delete_image_set(datastoreId=store_id, imageSetId=image_set_id)
            deleted = True
        time.sleep(2)
    raise AssertionError(f"image set did not finish deleting; last state {props['imageSetState']!r}")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"objects survived the bucket teardown: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _await_job(ctx, mi, store_id: str, job_id: str) -> dict:
    deadline = time.monotonic() + _bounded(ctx, IMPORT_WAIT_S)
    while True:
        job = mi.get_dicom_import_job(datastoreId=store_id, jobId=job_id)["jobProperties"]
        if job["jobStatus"] in {"COMPLETED", "FAILED"}:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"import job still {job['jobStatus']!r} at its deadline")
        time.sleep(2)


def _import_one_instance(ctx, mi, study: str, patient: str, name: bytes) -> tuple[str, str]:
    """A fresh ACTIVE data store holding one imported image set; returns both ids."""
    s3, iam = ctx.client("s3"), ctx.client("iam")
    label = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-ahi-src-").lower()
    # The role comes first: it propagates while the rest is built, and is deleted last.
    role = ctx.unique_name("sim2real-ahi-import-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "medical-imaging.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/dicom/*"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/result/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="dicom-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="dicom-io"))

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_object(Bucket=bucket, Key="dicom/one.dcm", Body=_part10(study, _uid(), _uid(), patient, name))

    store_id = mi.create_datastore(
        datastoreName=ctx.unique_name("sim2real-ahi-"), clientToken=uuid.uuid4().hex, tags=label
    )["datastoreId"]
    ctx.on_cleanup(lambda: _drop_store(ctx, mi, store_id))

    deadline = time.monotonic() + _bounded(ctx, STORE_WAIT_S)
    while mi.get_datastore(datastoreId=store_id)["datastoreProperties"]["datastoreStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError("data store never became ACTIVE")
        time.sleep(2)

    # fixed-wait: IAM reports no moment its new trust and policy reach the service, and a job
    # started before then fails in the service rather than being refused; the retry below
    # covers a synchronous refusal.
    time.sleep(10)
    # Until the role and policy reach the service, the start is refused with these answers.
    unpropagated = {
        ("AccessDeniedException", None),
        ("ValidationException",
         "The provided data access role does not have proper read permission to the input s3 prefix."),
    }
    delay = 2.0
    for attempt in range(8):
        try:
            job_id = mi.start_dicom_import_job(
                datastoreId=store_id, dataAccessRoleArn=role_arn, clientToken=uuid.uuid4().hex,
                jobName=ctx.unique_name("sim2real-ahi-job-"),
                inputS3Uri=f"s3://{bucket}/dicom/", outputS3Uri=f"s3://{bucket}/result/",
            )["jobId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            code = err["Code"]
            key = (code, None) if code == "AccessDeniedException" else (code, err.get("Message"))
            if key not in unpropagated or attempt == 7:
                raise
            time.sleep(delay)
            delay *= 2
    ctx.on_cleanup(lambda: _await_job(ctx, mi, store_id, job_id))
    job = _await_job(ctx, mi, store_id, job_id)
    assert job["jobStatus"] == "COMPLETED", f"import ended {job['jobStatus']!r}: {job.get('message')!r}"

    deadline = time.monotonic() + _bounded(ctx, INDEX_WAIT_S)
    criteria = {"filters": [{"operator": "EQUAL", "values": [{"DICOMStudyInstanceUID": study}]}]}
    while True:
        found = [
            s["imageSetId"]
            for page in mi.get_paginator("search_image_sets").paginate(
                datastoreId=store_id, searchCriteria=criteria
            )
            for s in page["imageSetsMetadataSummaries"]
        ]
        if found:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the imported study never became searchable")
        time.sleep(2)
    assert len(found) == 1, f"one instance imported, {len(found)} image sets found for its study"
    ctx.on_cleanup(lambda: _drop_image_set(ctx, mi, store_id, found[0]))
    return store_id, found[0]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetImageSet pinned to a version the image set never reached is refused as not found,
    while the same read pinned to version 1 returns it.
    """
    mi = ctx.client("medical-imaging")
    store_id, iset = _import_one_instance(ctx, mi, _uid(), "AHI-GETVER", b"Pinned^Read")

    pinned = mi.get_image_set(datastoreId=store_id, imageSetId=iset, versionId="1")
    assert (pinned["imageSetId"], pinned["versionId"], pinned["imageSetState"]) == (iset, "1", "ACTIVE"), (
        f"the version-1 read returned v{pinned['versionId']!r} {pinned['imageSetState']!r}"
    )

    code, message = _refusal(
        lambda: mi.get_image_set(datastoreId=store_id, imageSetId=iset, versionId="2")
    )
    assert (code, message) == ("ResourceNotFoundException", _ABSENT), (
        f"reading version 2 of a version-1 image set answered {code!r} {message!r}"
    )

    latest = mi.get_image_set(datastoreId=store_id, imageSetId=iset)
    assert latest["versionId"] == "1", f"after the refused read the latest version is {latest['versionId']!r}"
    versions = [
        v["versionId"]
        for page in mi.get_paginator("list_image_set_versions").paginate(
            datastoreId=store_id, imageSetId=iset
        )
        for v in page["imageSetPropertiesList"]
    ]
    assert versions == ["1"], f"the history of an unedited image set is {versions!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
