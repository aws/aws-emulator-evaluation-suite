"""update-image-set-metadata-keeps-prior-version-readable."""
from __future__ import annotations

import gzip
import json
import struct
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-image-set-metadata-keeps-prior-version-readable"
GROUP = "image-set-versions"
SERVICES = ["medical-imaging"]

_DATASTORE_WAIT_S = 900
_IMPORT_WAIT_S = 600
_TEARDOWN_WAIT_S = 300
_EXPLICIT_VR_LE = "1.2.840.10008.1.2.1"
_SECONDARY_CAPTURE = "1.2.840.10008.5.1.4.1.1.7"
_LONG_LENGTH_VRS = {"OB", "OW", "UN", "UT", "SQ"}
_PROPAGATION_CODES = {"AccessDeniedException", "ValidationException"}
# DatastoreId, ImageSetId and ImageFrameId share this documented pattern.
_ID_SHAPE = re.compile(r"[0-9a-z]{32}")


def _uid() -> str:
    """A UUID-derived DICOM UID under the 2.25 root."""
    return f"2.25.{uuid.uuid4().int}"


def _element(group: int, elem: int, vr: str, value) -> bytes:
    raw = value.encode("ascii") if isinstance(value, str) else value
    if len(raw) % 2:
        raw += b"\x00" if vr in ("UI", "OB") else b" "
    head = struct.pack("<HH", group, elem) + vr.encode("ascii")
    if vr in _LONG_LENGTH_VRS:
        return head + b"\x00\x00" + struct.pack("<I", len(raw)) + raw
    return head + struct.pack("<H", len(raw)) + raw


def _part10(study: str, series: str, instance: str, patient_id: str, side: int) -> bytes:
    """An uncompressed 8-bit monochrome Secondary Capture instance as a DICOM Part 10 file."""
    u16 = lambda n: struct.pack("<H", n)  # noqa: E731
    meta = b"".join(
        _element(*row)
        for row in [
            (0x0002, 0x0001, "OB", b"\x00\x01"),
            (0x0002, 0x0002, "UI", _SECONDARY_CAPTURE),
            (0x0002, 0x0003, "UI", instance),
            (0x0002, 0x0010, "UI", _EXPLICIT_VR_LE),
            (0x0002, 0x0012, "UI", "2.25.7"),
        ]
    )
    pixels = bytes((7 * i) % 256 for i in range(side * side))
    dataset = b"".join(
        _element(*row)
        for row in [
            (0x0008, 0x0016, "UI", _SECONDARY_CAPTURE),
            (0x0008, 0x0018, "UI", instance),
            (0x0008, 0x0020, "DA", "20250315"),
            (0x0008, 0x0030, "TM", "101500"),
            (0x0008, 0x0060, "CS", "OT"),
            (0x0010, 0x0010, "PN", "Doe^Jane"),
            (0x0010, 0x0020, "LO", patient_id),
            (0x0020, 0x000D, "UI", study),
            (0x0020, 0x000E, "UI", series),
            (0x0020, 0x0010, "SH", "7"),
            (0x0020, 0x0011, "IS", "3"),
            (0x0020, 0x0013, "IS", "1"),
            (0x0028, 0x0002, "US", u16(1)),
            (0x0028, 0x0004, "CS", "MONOCHROME2"),
            (0x0028, 0x0010, "US", u16(side)),
            (0x0028, 0x0011, "US", u16(side)),
            (0x0028, 0x0100, "US", u16(8)),
            (0x0028, 0x0101, "US", u16(8)),
            (0x0028, 0x0102, "US", u16(7)),
            (0x0028, 0x0103, "US", u16(0)),
            (0x7FE0, 0x0010, "OB", pixels),
        ]
    )
    header = _element(0x0002, 0x0000, "UL", struct.pack("<I", len(meta)))
    return bytes(128) + b"DICM" + header + meta + dataset


def _deadline(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 60.0, 30.0))
    return time.monotonic() + budget_s


def _poll(read, done, what: str, deadline: float):
    """Read until ``done(value)``, backing off from 2 s; raise naming the last value at the deadline."""
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} at the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _drop_datastore(ctx, mi, datastore_id: str) -> None:
    """Delete the data store once it has left CREATING and its image sets are gone, then wait
    until it reads DELETED."""

    def status() -> str:
        try:
            return mi.get_datastore(datastoreId=datastore_id)["datastoreProperties"]["datastoreStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "DELETED"
            raise

    if _poll(status, lambda s: s != "CREATING", "data store creation before deletion",
             _deadline(ctx, _DATASTORE_WAIT_S)) == "DELETED":
        return
    deadline = _deadline(ctx, _TEARDOWN_WAIT_S)
    pause = 2.0
    for _ in range(10):
        try:
            mi.delete_datastore(datastoreId=datastore_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # Image sets still deleting conflict; the operation's low request rate throttles.
            throttled = exc.response["ResponseMetadata"].get("HTTPStatusCode") == 429
            if not (throttled or code == "ConflictException") or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    else:
        raise AssertionError("DeleteDatastore was still refused after 10 attempts")

    _poll(status, lambda s: s == "DELETED", "data store deletion", deadline)


def _drop_image_set(ctx, mi, datastore_id: str, image_set_id: str) -> None:
    """Delete the image set once no update holds it LOCKED."""
    try:
        _poll(
            lambda: mi.get_image_set(datastoreId=datastore_id, imageSetId=image_set_id)["imageSetState"],
            lambda s: s != "LOCKED",
            "image set lock before deletion",
            _deadline(ctx, _TEARDOWN_WAIT_S),
        )
        mi.delete_image_set(datastoreId=datastore_id, imageSetId=image_set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"DeleteObjects left {len(errors)} object(s): {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="import-access")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _import_instance(ctx, mi) -> dict:
    """Create a data store, import one generated instance and return its image set."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-ahi-src-")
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
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/source/*"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/results/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="import-access", PolicyDocument=json.dumps(access))

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    datastore_id = mi.create_datastore(
        datastoreName=ctx.unique_name("sim2real-ahi-"),
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["datastoreId"]
    ctx.on_cleanup(lambda d=datastore_id: _drop_datastore(ctx, mi, d))
    assert _ID_SHAPE.fullmatch(datastore_id), (
        f"datastoreId has {len(datastore_id)} characters, not 32 of [0-9a-z]"
    )

    study, series, instance = _uid(), _uid(), _uid()
    patient_id = ctx.unique_name("pt-")
    s3.put_object(
        Bucket=bucket, Key="source/one.dcm", Body=_part10(study, series, instance, patient_id, 8)
    )

    _poll(
        lambda: mi.get_datastore(datastoreId=datastore_id)["datastoreProperties"]["datastoreStatus"],
        lambda s: s == "ACTIVE",
        "data store creation",
        _deadline(ctx, _DATASTORE_WAIT_S),
    )

    # fixed-wait: IAM exposes no signal that a new role's trust policy is assumable; the
    # retry below covers a synchronous refusal, this pause the service's own assume.
    time.sleep(15)
    job_id = None
    pause = 2.0
    for attempt in range(8):
        try:
            job_id = mi.start_dicom_import_job(
                jobName=ctx.unique_name("sim2real-ahi-job-"),
                datastoreId=datastore_id,
                dataAccessRoleArn=role_arn,
                clientToken=str(uuid.uuid4()),
                inputS3Uri=f"s3://{bucket}/source/",
                outputS3Uri=f"s3://{bucket}/results/",
            )["jobId"]
            break
        except ClientError as exc:
            # A just-created role or its policy is refused until IAM propagates it.
            if exc.response["Error"]["Code"] not in _PROPAGATION_CODES or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)

    _poll(
        lambda: mi.get_dicom_import_job(datastoreId=datastore_id, jobId=job_id)["jobProperties"],
        lambda j: j["jobStatus"] == "COMPLETED",
        "import job",
        _deadline(ctx, _IMPORT_WAIT_S),
    )

    found = _poll(
        lambda: mi.search_image_sets(
            datastoreId=datastore_id,
            searchCriteria={"filters": [{"operator": "EQUAL", "values": [{"DICOMStudyInstanceUID": study}]}]},
        )["imageSetsMetadataSummaries"],
        lambda rows: len(rows) > 0,
        "image set for the imported study",
        _deadline(ctx, 120),
    )
    image_set_id = found[0]["imageSetId"]
    ctx.on_cleanup(lambda i=image_set_id: _drop_image_set(ctx, mi, datastore_id, i))
    assert _ID_SHAPE.fullmatch(image_set_id), (
        f"imageSetId has {len(image_set_id)} characters, not 32 of [0-9a-z]"
    )
    assert len(found) == 1, f"one instance should yield one image set, search returned {len(found)}"
    return {"datastore_id": datastore_id, "image_set_id": image_set_id, "study": study}


def _patient_name(mi, datastore_id: str, image_set_id: str, version: str | None = None) -> str:
    extra = {"versionId": version} if version else {}
    blob = mi.get_image_set_metadata(datastoreId=datastore_id, imageSetId=image_set_id, **extra)
    return json.loads(gzip.decompress(blob["imageSetMetadataBlob"].read()))["Patient"]["DICOM"]["PatientName"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An image set metadata update adds version 2 to ListImageSetVersions while version 1 stays
    readable with its original value, and the versionless read follows version 2.
    """
    mi = ctx.client("medical-imaging")
    made = _import_instance(ctx, mi)
    datastore_id, image_set_id = made["datastore_id"], made["image_set_id"]
    imported = _patient_name(mi, datastore_id, image_set_id, "1")
    assert imported == "Doe^Jane", f"version 1 holds PatientName {imported!r}, expected 'Doe^Jane'"

    edit = json.dumps({"SchemaVersion": 1.1, "Patient": {"DICOM": {"PatientName": "Roe^Richard"}}})
    started = mi.update_image_set_metadata(
        datastoreId=datastore_id,
        imageSetId=image_set_id,
        latestVersionId="1",
        updateImageSetMetadataUpdates={"DICOMUpdates": {"updatableAttributes": edit.encode()}},
    )
    assert started["latestVersionId"] == "2", f"the update minted version {started['latestVersionId']!r}"
    settled = _poll(
        lambda: mi.get_image_set(datastoreId=datastore_id, imageSetId=image_set_id),
        lambda s: s["imageSetWorkflowStatus"] == "UPDATED",
        "image set update",
        _deadline(ctx, _TEARDOWN_WAIT_S),
    )
    assert (settled["versionId"], settled["imageSetState"]) == ("2", "ACTIVE"), (
        f"after the update the image set reads version {settled['versionId']!r} in state "
        f"{settled['imageSetState']!r}, expected '2' and 'ACTIVE'"
    )

    rows = {}
    for page in mi.get_paginator("list_image_set_versions").paginate(
        datastoreId=datastore_id, imageSetId=image_set_id
    ):
        rows.update({r["versionId"]: r for r in page["imageSetPropertiesList"]})
    assert sorted(rows) == ["1", "2"], f"ListImageSetVersions lists versions {sorted(rows)!r}"
    assert rows["2"]["ImageSetWorkflowStatus"] == "UPDATED", (
        f"version 2 is listed as {rows['2']['ImageSetWorkflowStatus']!r}, expected 'UPDATED'"
    )
    named = {r["imageSetId"] for r in rows.values()}
    assert named == {image_set_id}, (
        f"the versions name {len(named)} image set id(s), {len(named - {image_set_id})} of them not the listed one"
    )

    names = (
        _patient_name(mi, datastore_id, image_set_id, "1"),
        _patient_name(mi, datastore_id, image_set_id, "2"),
        _patient_name(mi, datastore_id, image_set_id),
    )
    assert names == ("Doe^Jane", "Roe^Richard", "Roe^Richard"), (
        f"patient names for version 1, version 2 and the latest read are {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
