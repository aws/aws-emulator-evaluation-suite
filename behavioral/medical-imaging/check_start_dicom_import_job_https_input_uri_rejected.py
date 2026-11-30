"""start-dicom-import-job-https-input-uri-rejected."""
from __future__ import annotations

import json
import re
import struct
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-dicom-import-job-https-input-uri-rejected"
GROUP = "data-plane"
SERVICES = ["medical-imaging"]

_SECONDARY_CAPTURE = "1.2.840.10008.5.1.4.1.1.7"
_EXPLICIT_LE = "1.2.840.10008.1.2.1"
_LONG_VRS = {"OB", "OW", "SQ", "UN", "UT"}
_JOB_ID = re.compile(r"[0-9a-z]{1,32}")
_IMAGE_SET_ID = re.compile(r"[0-9a-z]{32}")
_S3_URI_REFUSAL = (
    "1 validation error detected: inputS3Uri failed to satisfy constraint: Member must satisfy "
    r"regular expression pattern: s3://[a-z0-9][\.\-a-z0-9]{1,61}[a-z0-9](/.*)?"
)


def _element(group: int, element: int, vr: str, payload: bytes) -> bytes:
    """One explicit-VR little-endian data element, padded to even length."""
    if len(payload) % 2:
        payload += b"\0" if vr == "UI" else b" "
    head = struct.pack("<HH", group, element) + vr.encode()
    if vr in _LONG_VRS:
        return head + b"\0\0" + struct.pack("<I", len(payload)) + payload
    return head + struct.pack("<H", len(payload)) + payload


def _uid() -> str:
    return "2.25." + str(uuid.uuid4().int)


def _p10(study: str, series: str, instance: str, patient_id: str) -> bytes:
    """A 2x2 8-bit monochrome secondary-capture DICOM Part 10 file."""
    group2 = (
        _element(0x0002, 0x0001, "OB", b"\0\1")
        + _element(0x0002, 0x0002, "UI", _SECONDARY_CAPTURE.encode())
        + _element(0x0002, 0x0003, "UI", instance.encode())
        + _element(0x0002, 0x0010, "UI", _EXPLICIT_LE.encode())
        + _element(0x0002, 0x0012, "UI", b"2.25.1")
    )
    header = _element(0x0002, 0x0000, "UL", struct.pack("<I", len(group2))) + group2
    u16 = lambda v: struct.pack("<H", v)  # noqa: E731
    body = (
        _element(0x0008, 0x0016, "UI", _SECONDARY_CAPTURE.encode())
        + _element(0x0008, 0x0018, "UI", instance.encode())
        + _element(0x0008, 0x0020, "DA", b"20230615")
        + _element(0x0008, 0x0060, "CS", b"OT")
        + _element(0x0010, 0x0010, "PN", b"Doe^Jane")
        + _element(0x0010, 0x0020, "LO", patient_id.encode())
        + _element(0x0020, 0x000D, "UI", study.encode())
        + _element(0x0020, 0x000E, "UI", series.encode())
        + _element(0x0020, 0x0013, "IS", b"1")
        + _element(0x0028, 0x0002, "US", u16(1))
        + _element(0x0028, 0x0004, "CS", b"MONOCHROME2")
        + _element(0x0028, 0x0010, "US", u16(2))
        + _element(0x0028, 0x0011, "US", u16(2))
        + _element(0x0028, 0x0100, "US", u16(8))
        + _element(0x0028, 0x0101, "US", u16(8))
        + _element(0x0028, 0x0102, "US", u16(7))
        + _element(0x0028, 0x0103, "US", u16(0))
        + _element(0x7FE0, 0x0010, "OB", bytes([10, 60, 120, 250]))
    )
    return b"\0" * 128 + b"DICM" + header + body


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _paced(call):
    """Run ``call``; datastore create and delete are rate limited, so a throttle is retried a
    bounded number of times with backoff."""
    pause = 2.0
    for attempt in range(6):
        try:
            return call()
        except ClientError as exc:
            # AWS reports this throttle as one comma-joined code naming both throttle shapes.
            if "ThrottlingException" not in exc.response["Error"]["Code"] or attempt == 5:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _new_datastore(mi, name: str) -> str:
    return _paced(lambda: mi.create_datastore(
        datastoreName=name, clientToken=uuid.uuid4().hex, tags={"sim2real": CHECK}
    ))["datastoreId"]


def _start_import(mi, **request) -> dict:
    """StartDICOMImportJob; a new role's trust can lag, so AccessDenied is retried a bounded time."""
    pause = 2.0
    for attempt in range(10):
        try:
            return mi.start_dicom_import_job(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise AssertionError(f"could not delete {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_datastore(mi, datastore_id: str, budget_s: float = 50.0) -> None:
    """Delete the datastore once its image sets are gone; a conflict means one is still deleting."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            _paced(lambda: mi.delete_datastore(datastoreId=datastore_id))
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _stage_import(ctx, mi, s3, iam, patient_id: str):
    """Bucket, import role and an ACTIVE datastore; returns (datastore_id, role_arn, bucket, study)."""
    bucket = ctx.unique_name("sim2real-ahi-uri-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-ahi-uri-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "medical-imaging.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::{bucket}/dicom/*"},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/report/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="import-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="import-io"), "NoSuchEntity"
    ))

    study = _uid()
    s3.put_object(
        Bucket=bucket, Key="dicom/one.dcm", Body=_p10(study, _uid(), _uid(), patient_id)
    )

    datastore_id = _new_datastore(mi, ctx.unique_name("sim2real-ahi-uri-"))
    ctx.on_cleanup(lambda: _drop_datastore(mi, datastore_id))
    _until(
        lambda: mi.get_datastore(datastoreId=datastore_id)["datastoreProperties"]["datastoreStatus"],
        lambda s: s == "ACTIVE", "datastore ACTIVE", 600,
    )
    return datastore_id, role_arn, bucket, study


def _jobs(mi, datastore_id: str) -> list[str]:
    return sorted(
        j["jobId"]
        for page in mi.get_paginator("list_dicom_import_jobs").paginate(datastoreId=datastore_id)
        for j in page["jobSummaries"]
    )


def _image_set_state(mi, datastore_id: str, image_set_id: str) -> str:
    try:
        return mi.get_image_set(datastoreId=datastore_id, imageSetId=image_set_id)["imageSetState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_image_set(mi, datastore_id: str, image_set_id: str) -> None:
    """Delete the image set unless it already reads deleted or gone, then wait for that."""
    if _image_set_state(mi, datastore_id, image_set_id) not in ("DELETED", "GONE"):
        mi.delete_image_set(datastoreId=datastore_id, imageSetId=image_set_id)
    _until(
        lambda: _image_set_state(mi, datastore_id, image_set_id),
        lambda s: s in ("DELETED", "GONE"), "image set deleted", 40,
    )


def _shaped(value, pattern: re.Pattern, what: str) -> str:
    """``value`` if it is a string fully matching ``pattern``; otherwise the check fails."""
    assert isinstance(value, str) and pattern.fullmatch(value), (
        f"{what} has shape {type(value).__name__} of length {len(str(value))}, "
        f"not {pattern.pattern}"
    )
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDICOMImportJob refuses an input location written as an https URL rather than an
    s3:// URI and records no job; the s3:// form of the same location imports the instance."""
    mi = ctx.client("medical-imaging")
    s3 = ctx.client("s3")
    datastore_id, role_arn, bucket, study = _stage_import(
        ctx, mi, s3, ctx.client("iam"), "PID-" + uuid.uuid4().hex[:10].upper()
    )

    def start(input_uri: str) -> dict:
        return _start_import(mi,
            jobName=ctx.unique_name("sim2real-ahi-uri-")[:64],
            datastoreId=datastore_id,
            dataAccessRoleArn=role_arn,
            clientToken=uuid.uuid4().hex,
            inputS3Uri=input_uri,
            outputS3Uri=f"s3://{bucket}/report/",
        )

    https_uri = f"https://{bucket}.s3.{ctx.region}.amazonaws.com/dicom/"
    got = _refusal(lambda: start(https_uri))
    assert got == ("ValidationException", _S3_URI_REFUSAL), (
        f"an https input location answered {got!r}"
    )
    listed = _jobs(mi, datastore_id)
    assert listed == [], f"the refused import left {len(listed)} job(s) on the datastore"

    job_id = start(f"s3://{bucket}/dicom/")["jobId"]
    _shaped(job_id, _JOB_ID, "StartDICOMImportJob jobId")
    job = _until(
        lambda: mi.get_dicom_import_job(datastoreId=datastore_id, jobId=job_id)["jobProperties"],
        lambda p: p["jobStatus"] in ("COMPLETED", "FAILED"), "import job terminal", 900,
    )
    assert job["jobStatus"] == "COMPLETED", f"the s3:// import ended {job['jobStatus']!r}: {job!r}"
    hits = _until(
        lambda: mi.search_image_sets(
            datastoreId=datastore_id,
            searchCriteria={"filters": [
                {"operator": "EQUAL", "values": [{"DICOMStudyInstanceUID": study}]}
            ]},
        )["imageSetsMetadataSummaries"],
        bool, "image set searchable", 120,
    )
    for hit in hits:
        ctx.on_cleanup(lambda sid=hit["imageSetId"]: _drop_image_set(mi, datastore_id, sid))
    assert len(hits) == 1, f"the s3:// import of one instance gave {len(hits)} image set(s)"
    _shaped(hits[0]["imageSetId"], _IMAGE_SET_ID, "SearchImageSets imageSetId")
    listed = _jobs(mi, datastore_id)
    assert listed == [job_id], f"the datastore lists {len(listed)} job(s), expected only the s3:// one"

    for hit in hits:
        _drop_image_set(mi, datastore_id, hit["imageSetId"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
