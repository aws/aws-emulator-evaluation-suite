"""update-image-set-metadata-revert-with-dicom-updates-rejected."""
from __future__ import annotations

import gzip
import json
import re
import struct
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-image-set-metadata-revert-with-dicom-updates-rejected"
GROUP = "versioning"
SERVICES = ["medical-imaging"]

_ORIGINAL_NAME = "Original^Patient"
_EDITED_NAME = "Edited^Patient"
_RETRIED_NAME = "Retried^Patient"
_UNPROPAGATED = {
    "The provided data access role does not have read access to the input S3 URI.",
    "The provided data access role does not have write access to the output S3 URI.",
}
_DATASTORE_WAIT_S = 300.0
_IMPORT_WAIT_S = 900.0
_INDEX_WAIT_S = 120.0
_UPDATE_WAIT_S = 300.0
_SLOW_DOWN = "Conflict performing multiple actions on ImageSet. Please slow down and retry request."
_LONG_VRS = {"OB", "OW", "UN", "SQ", "UT"}
_RESOURCE_ID = r"[0-9a-z]{32}"
_JOB_ID = r"[0-9a-z]{1,32}"


def _element(group: int, number: int, vr: str, value: bytes) -> bytes:
    """One explicit-VR little-endian element, padded to even length."""
    if len(value) & 1:
        value = value + (b"\x00" if vr == "UI" else b" ")
    head = struct.pack("<HH", group, number) + vr.encode("ascii")
    if vr in _LONG_VRS:
        return head + b"\x00\x00" + struct.pack("<I", len(value)) + value
    return head + struct.pack("<H", len(value)) + value


def _dicom_part10(study: str, series: str, instance: str) -> bytes:
    """A 2x2 8-bit secondary-capture instance whose patient is _ORIGINAL_NAME."""
    sop_class = b"1.2.840.10008.5.1.4.1.1.7"
    u16 = lambda n: struct.pack("<H", n)  # noqa: E731
    file_meta = b"".join(
        _element(0x0002, n, vr, v)
        for n, vr, v in (
            (0x0001, "OB", b"\x00\x01"),
            (0x0002, "UI", sop_class),
            (0x0003, "UI", instance.encode()),
            (0x0010, "UI", b"1.2.840.10008.1.2.1"),
            (0x0012, "UI", b"1.2.826.0.1.3680043.9.7433.1.1"),
        )
    )
    rows = [
        (0x0008, 0x0016, "UI", sop_class),
        (0x0008, 0x0018, "UI", instance.encode()),
        (0x0008, 0x0020, "DA", b"20230615"),
        (0x0008, 0x0030, "TM", b"101500"),
        (0x0008, 0x0060, "CS", b"OT"),
        (0x0010, 0x0010, "PN", _ORIGINAL_NAME.encode()),
        (0x0010, 0x0020, "LO", b"MRN-REVERT-7"),
        (0x0010, 0x0040, "CS", b"F"),
        (0x0020, 0x000D, "UI", study.encode()),
        (0x0020, 0x000E, "UI", series.encode()),
        (0x0020, 0x0010, "SH", b"7"),
        (0x0020, 0x0011, "IS", b"1"),
        (0x0020, 0x0013, "IS", b"1"),
        (0x0028, 0x0002, "US", u16(1)),
        (0x0028, 0x0004, "CS", b"MONOCHROME2"),
        (0x0028, 0x0010, "US", u16(2)),
        (0x0028, 0x0011, "US", u16(2)),
        (0x0028, 0x0100, "US", u16(8)),
        (0x0028, 0x0101, "US", u16(8)),
        (0x0028, 0x0102, "US", u16(7)),
        (0x0028, 0x0103, "US", u16(0)),
        (0x7FE0, 0x0010, "OW", bytes([10, 60, 120, 240])),
    ]
    body = b"".join(_element(g, n, vr, v) for g, n, vr, v in rows)
    group_length = _element(0x0002, 0x0000, "UL", struct.pack("<I", len(file_meta)))
    return bytes(128) + b"DICM" + group_length + file_meta + body


def _shaped(value, pattern: str, name: str) -> None:
    """Fail unless ``value`` is a string matching the model's ``pattern`` for ``name``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{name} should match ^{pattern}$, got {value!r}"
    )


def _uid() -> str:
    return f"2.25.{uuid.uuid4().int}"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an acceptance raises, quoting the response."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    resp.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was expected to be refused but was accepted: {resp!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"objects left in the bucket: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role: str) -> None:
    try:
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_datastore(mi, datastore_id: str) -> None:
    """Delete the datastore, backing off while it is still held or the delete is throttled."""
    delay = 2.0
    for _ in range(10):
        try:
            mi.delete_datastore(datastoreId=datastore_id)
            return
        except ClientError as exc:
            # A throttled delete names its codes as one comma-separated list.
            codes = {c.strip() for c in exc.response["Error"]["Code"].split(",")}
            if "ResourceNotFoundException" in codes:
                return
            if not codes & {"ConflictException", "ThrottlingException"}:
                raise
        time.sleep(delay)
        delay = min(delay * 1.7, 30.0)
    raise AssertionError("the datastore delete was still refused after 10 attempts")


def _drop_image_set(mi, datastore_id: str, image_set_id: str, cleanup_wait_s: float = 300.0) -> None:
    """Delete the image set once no update holds it LOCKED, then wait until it reads as deleted."""

    def state():
        try:
            return mi.get_image_set(datastoreId=datastore_id, imageSetId=image_set_id)["imageSetState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return "DELETED"

    if _until(state, lambda v: v != "LOCKED", "the image set unlocking", cleanup_wait_s) == "DELETED":
        return
    delay = 2.0
    for attempt in range(10):
        try:
            mi.delete_image_set(datastoreId=datastore_id, imageSetId=image_set_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A delete just after an update can still collide with that update's bookkeeping.
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.7, 20.0)
    _until(state, lambda v: v == "DELETED", "the image set deletion", cleanup_wait_s)


def _await_job(mi, datastore_id: str, job_id: str, cleanup_wait_s: float = 600.0) -> None:
    """Hold teardown of the job's role, bucket and datastore until the import has finished."""
    _until(
        lambda: mi.get_dicom_import_job(datastoreId=datastore_id, jobId=job_id)["jobProperties"][
            "jobStatus"
        ],
        lambda v: v in ("COMPLETED", "FAILED"),
        "the import job's end",
        cleanup_wait_s,
    )


def _cap(ctx, wait_s: float) -> float:
    """``wait_s``, shortened to leave a minute of the runner's budget for teardown."""
    left = ctx.time_left()
    return wait_s if left is None else max(1.0, min(wait_s, left - 60))


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise with the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _start_import(mi, ctx, datastore_id: str, role_arn: str, bucket: str) -> str:
    """Start the import, retrying only the refusals a freshly created role and policy answer until
    IAM propagates them."""
    delay = 2.0
    for attempt in range(10):
        try:
            return mi.start_dicom_import_job(
                jobName=ctx.unique_name("sim2real-revert-imp"),
                datastoreId=datastore_id,
                dataAccessRoleArn=role_arn,
                clientToken=uuid.uuid4().hex,
                inputS3Uri=f"s3://{bucket}/dicom/",
                outputS3Uri=f"s3://{bucket}/results/",
            )["jobId"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException" and err.get("Message") in _UNPROPAGATED
            )
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.7, 15.0)
    raise AssertionError("unreachable")


def _patient_name(mi, datastore_id: str, image_set_id: str) -> str:
    blob = mi.get_image_set_metadata(datastoreId=datastore_id, imageSetId=image_set_id)
    doc = json.loads(gzip.decompress(blob["imageSetMetadataBlob"].read()))
    return doc["Patient"]["DICOM"]["PatientName"]


def _settled(mi, datastore_id: str, image_set_id: str, version: str, ctx) -> None:
    """Wait until ``version`` is current and its update workflow reads UPDATED."""
    _until(
        lambda: mi.get_image_set(datastoreId=datastore_id, imageSetId=image_set_id),
        lambda s: _updated(s, version),
        "the image set update",
        _cap(ctx, _UPDATE_WAIT_S),
    )


def _updated(props: dict, version: str) -> bool:
    """True once ``version`` is current and UPDATED; UPDATE_FAILED on it raises."""
    if props["versionId"] != version:
        return False
    status = props["imageSetWorkflowStatus"]
    assert status != "UPDATE_FAILED", (
        f"the update to version {version!r} reached 'UPDATE_FAILED', expected 'UPDATED': "
        f"{props.get('message')!r}"
    )
    return status == "UPDATED"


def _datastore_active(status: str) -> bool:
    """True once the datastore is ACTIVE; CREATE_FAILED raises."""
    assert status != "CREATE_FAILED", "the datastore reached 'CREATE_FAILED', expected 'ACTIVE'"
    return status == "ACTIVE"


def _import_completed(job: dict) -> bool:
    """True once the import job is COMPLETED; FAILED raises with the job's message."""
    assert job["jobStatus"] != "FAILED", (
        f"the import job reached 'FAILED', expected 'COMPLETED': {job.get('message')!r}"
    )
    return job["jobStatus"] == "COMPLETED"


def _versions(mi, datastore_id: str, image_set_id: str) -> list[str]:
    found = []
    for page in mi.get_paginator("list_image_set_versions").paginate(
        datastoreId=datastore_id, imageSetId=image_set_id
    ):
        found.extend(p["versionId"] for p in page["imageSetPropertiesList"])
    return sorted(found, key=int)


def _accepted_update(mi, **request) -> dict:
    """UpdateImageSetMetadata, resent with backoff only while the image set answers the
    retryable ConflictException it gives while still busy with its own bookkeeping."""
    delay = 2.0
    for attempt in range(6):
        try:
            return mi.update_image_set_metadata(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            busy = err["Code"] == "ConflictException" and err.get("Message") == _SLOW_DOWN
            if not busy or attempt == 5:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _name_update(name: str) -> dict:
    doc = {"SchemaVersion": 1.1, "Patient": {"DICOM": {"PatientName": name}}}
    return {"updatableAttributes": json.dumps(doc).encode("utf-8")}


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An update naming both revertToVersionId and DICOMUpdates is refused with ValidationException
    and leaves the image set's version and metadata as they were; the same DICOMUpdates sent
    alone is then applied as the next version.

    Reference: https://docs.aws.amazon.com/healthimaging/latest/APIReference/API_UpdateImageSetMetadata.html
    """
    mi = ctx.client("medical-imaging")
    # The SDK refuses a union with two members before sending; the service must refuse it itself.
    raw_mi = ctx.client("medical-imaging", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-revert").lower()
    # us-east-1 is S3's default location and takes no LocationConstraint.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-revert-role")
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
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/dicom/*"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/results/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="import-io", PolicyDocument=json.dumps(access))

    study, series, instance = _uid(), _uid(), _uid()
    s3.put_object(Bucket=bucket, Key="dicom/one.dcm", Body=_dicom_part10(study, series, instance))

    datastore_id = mi.create_datastore(
        datastoreName=ctx.unique_name("sim2real-revert-ds"),
        clientToken=uuid.uuid4().hex,
        tags={"sim2real": CHECK},
    )["datastoreId"]
    ctx.on_cleanup(lambda: _drop_datastore(mi, datastore_id))
    _shaped(datastore_id, _RESOURCE_ID, "datastoreId")
    _until(
        lambda: mi.get_datastore(datastoreId=datastore_id)["datastoreProperties"]["datastoreStatus"],
        _datastore_active,
        "datastore creation",
        _cap(ctx, _DATASTORE_WAIT_S),
    )

    job_id = _start_import(mi, ctx, datastore_id, role_arn, bucket)
    ctx.on_cleanup(lambda: _await_job(mi, datastore_id, job_id))
    _shaped(job_id, _JOB_ID, "jobId")
    _until(
        lambda: mi.get_dicom_import_job(datastoreId=datastore_id, jobId=job_id)["jobProperties"],
        _import_completed,
        "the DICOM import",
        _cap(ctx, _IMPORT_WAIT_S),
    )

    query = {"filters": [{"operator": "EQUAL", "values": [{"DICOMStudyInstanceUID": study}]}]}
    hits = _until(
        lambda: mi.search_image_sets(datastoreId=datastore_id, searchCriteria=query)[
            "imageSetsMetadataSummaries"
        ],
        bool,
        "indexing of the imported study",
        _cap(ctx, _INDEX_WAIT_S),
    )
    assert len(hits) == 1, f"expected one image set for the study, found {len(hits)}"
    image_set_id = hits[0]["imageSetId"]
    ctx.on_cleanup(lambda: _drop_image_set(mi, datastore_id, image_set_id))
    _shaped(image_set_id, _RESOURCE_ID, "imageSetId")
    imported = mi.get_image_set(datastoreId=datastore_id, imageSetId=image_set_id)
    assert imported["versionId"] == "1", f"a fresh import should be version '1', got {imported['versionId']!r}"
    name = _patient_name(mi, datastore_id, image_set_id)
    assert name == _ORIGINAL_NAME, f"imported PatientName is {name!r}, expected {_ORIGINAL_NAME!r}"

    # Positive control: the same DICOMUpdates on its own is accepted and becomes version 2.
    edited = _accepted_update(
        mi,
        datastoreId=datastore_id,
        imageSetId=image_set_id,
        latestVersionId="1",
        updateImageSetMetadataUpdates={"DICOMUpdates": _name_update(_EDITED_NAME)},
    )
    assert edited["latestVersionId"] == "2", f"edit produced version {edited['latestVersionId']!r}, expected '2'"
    _settled(mi, datastore_id, image_set_id, "2", ctx)
    name = _patient_name(mi, datastore_id, image_set_id)
    assert name == _EDITED_NAME, f"PatientName after the edit is {name!r}, expected {_EDITED_NAME!r}"

    got = _refusal(lambda: raw_mi.update_image_set_metadata(
        datastoreId=datastore_id,
        imageSetId=image_set_id,
        latestVersionId="2",
        updateImageSetMetadataUpdates={
            "DICOMUpdates": _name_update(_RETRIED_NAME),
            "revertToVersionId": "1",
        },
    ))
    expected = (
        "ValidationException",
        "The revertToVersionId and DICOMUpdates parameters cannot both be provided in a single "
        "action. Please set one parameter to null and try again.",
    )
    assert got == expected, f"both union members answered {got!r}, expected {expected!r}"

    unchanged = mi.get_image_set(datastoreId=datastore_id, imageSetId=image_set_id)
    assert (unchanged["versionId"], unchanged["imageSetState"]) == ("2", "ACTIVE"), (
        f"after the refusal the image set is version {unchanged['versionId']!r} in state "
        f"{unchanged['imageSetState']!r}, expected '2' and 'ACTIVE'"
    )
    name = _patient_name(mi, datastore_id, image_set_id)
    assert name == _EDITED_NAME, f"PatientName after the refusal is {name!r}, expected {_EDITED_NAME!r}"

    # Legal neighbour: the identical DICOMUpdates without revertToVersionId is accepted.
    applied = _accepted_update(
        mi,
        datastoreId=datastore_id,
        imageSetId=image_set_id,
        latestVersionId="2",
        updateImageSetMetadataUpdates={"DICOMUpdates": _name_update(_RETRIED_NAME)},
    )
    assert applied["latestVersionId"] == "3", (
        f"the update alone produced version {applied['latestVersionId']!r}, expected '3'"
    )
    _settled(mi, datastore_id, image_set_id, "3", ctx)
    name = _patient_name(mi, datastore_id, image_set_id)
    assert name == _RETRIED_NAME, f"PatientName after the update is {name!r}, expected {_RETRIED_NAME!r}"

    history = _versions(mi, datastore_id, image_set_id)
    assert history == ["1", "2", "3"], f"image set versions are {history!r}, expected ['1', '2', '3']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
