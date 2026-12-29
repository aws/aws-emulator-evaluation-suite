"""list-image-set-versions-token-from-search-image-sets-rejected."""
from __future__ import annotations

import json
import re
import struct
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-image-set-versions-token-from-search-image-sets-rejected"
GROUP = "pagination"
SERVICES = ["medical-imaging"]

_LE_EXPLICIT = "1.2.840.10008.1.2.1"
_SC_CLASS = "1.2.840.10008.5.1.4.1.1.7"
_WIDE = {"OB", "OW", "UN", "SQ", "UT", "OF"}
_HEX32 = re.compile(r"[0-9a-f]{32}")
# A new datastore can stay CREATING for several minutes.
_PROVISION_WAIT_S = 900.0


def _new_uid() -> str:
    return "2.25." + str(uuid.uuid4().int)


def _tlv(group: int, elem: int, vr: str, value: bytes) -> bytes:
    """One explicit-VR little-endian data element, padded to an even length."""
    if len(value) & 1:
        value += b"\x00" if vr in ("UI", "OB", "OW") else b" "
    out = struct.pack("<HH2s", group, elem, vr.encode())
    if vr in _WIDE:
        return out + b"\x00\x00" + struct.pack("<I", len(value)) + value
    return out + struct.pack("<H", len(value)) + value


def _u16(n: int) -> bytes:
    return struct.pack("<H", n)


def _dicom(patient: str, name: str) -> bytes:
    """A 4x4 8-bit monochrome secondary-capture instance, its own study, as a Part 10 file."""
    instance = _new_uid()
    meta = (
        _tlv(0x0002, 0x0001, "OB", b"\x00\x01")
        + _tlv(0x0002, 0x0002, "UI", _SC_CLASS.encode())
        + _tlv(0x0002, 0x0003, "UI", instance.encode())
        + _tlv(0x0002, 0x0010, "UI", _LE_EXPLICIT.encode())
        + _tlv(0x0002, 0x0012, "UI", _new_uid().encode())
    )
    data = b"".join([
        _tlv(0x0008, 0x0016, "UI", _SC_CLASS.encode()),
        _tlv(0x0008, 0x0018, "UI", instance.encode()),
        _tlv(0x0008, 0x0020, "DA", b"20240301"),
        _tlv(0x0008, 0x0030, "TM", b"093000"),
        _tlv(0x0008, 0x0060, "CS", b"OT"),
        _tlv(0x0010, 0x0010, "PN", name.encode()),
        _tlv(0x0010, 0x0020, "LO", patient.encode()),
        _tlv(0x0020, 0x000D, "UI", _new_uid().encode()),
        _tlv(0x0020, 0x000E, "UI", _new_uid().encode()),
        _tlv(0x0020, 0x0011, "IS", b"1"),
        _tlv(0x0020, 0x0013, "IS", b"1"),
        _tlv(0x0028, 0x0002, "US", _u16(1)),
        _tlv(0x0028, 0x0004, "CS", b"MONOCHROME2"),
        _tlv(0x0028, 0x0010, "US", _u16(4)),
        _tlv(0x0028, 0x0011, "US", _u16(4)),
        _tlv(0x0028, 0x0100, "US", _u16(8)),
        _tlv(0x0028, 0x0101, "US", _u16(8)),
        _tlv(0x0028, 0x0102, "US", _u16(7)),
        _tlv(0x0028, 0x0103, "US", _u16(0)),
        _tlv(0x7FE0, 0x0010, "OW", bytes(i * 16 for i in range(16))),
    ])
    head = _tlv(0x0002, 0x0000, "UL", struct.pack("<I", len(meta)))
    return b"\x00" * 128 + b"DICM" + head + meta + data


def _poll(ctx, read, ok, what: str, cap: float = 600.0):
    """Reads until ``ok(value)``, backing off from 1 s, within the check's remaining time."""
    left = ctx.time_left()
    limit = cap if left is None else max(5.0, min(cap, left - 60))
    end = time.monotonic() + limit
    pause = 1.0
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached in {limit:.0f}s, last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _refused(call) -> tuple:
    """``(code, message)`` of the refusal; an unexpected success raises, quoting the answer."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _image_set_gone(ctx, mi, store: str, image_set: str) -> None:
    def state():
        try:
            return mi.get_image_set(datastoreId=store, imageSetId=image_set)["imageSetState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    _poll(ctx, state, lambda s: s in ("DELETED", "GONE"), "image set removal", 240)


def _purge_store(ctx, mi, store: str) -> None:
    """Deletes every image set in the store, waits until each is gone, then deletes the store."""
    # A store still CREATING refuses both the search and the delete.
    _poll(ctx, lambda: mi.get_datastore(datastoreId=store)["datastoreProperties"]["datastoreStatus"],
          lambda s: s != "CREATING", "datastore out of CREATING", _PROVISION_WAIT_S)
    held, token = [], None
    while True:
        page = mi.search_image_sets(datastoreId=store, **({"nextToken": token} if token else {}))
        held += [s["imageSetId"] for s in page["imageSetsMetadataSummaries"]]
        token = page.get("nextToken")
        if not token:
            break
    for image_set in held:
        try:
            mi.delete_image_set(datastoreId=store, imageSetId=image_set)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    for image_set in held:
        _image_set_gone(ctx, mi, store, image_set)
    for attempt in range(10):
        try:
            mi.delete_datastore(datastoreId=store)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # Deleted image sets can hold the store for a short while after they read DELETED.
            if "ConflictException" not in code or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _store_with_importer(ctx, mi):
    """An ACTIVE datastore, a source bucket and a role HealthImaging assumes to read it."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-ahi-src-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-ahi-reader-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "medical-imaging.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/src/*"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/results/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="dicom-source", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="dicom-source"))

    store = mi.create_datastore(datastoreName=ctx.unique_name("sim2real-ahi-store-"),
                                clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK})["datastoreId"]
    ctx.on_cleanup(lambda: _purge_store(ctx, mi, store))
    _poll(ctx, lambda: mi.get_datastore(datastoreId=store)["datastoreProperties"]["datastoreStatus"],
          lambda s: s == "ACTIVE", "datastore ACTIVE", _PROVISION_WAIT_S)
    return s3, bucket, arn, store


def _import(ctx, mi, s3, bucket: str, arn: str, store: str, batch: str, files: dict) -> None:
    """Writes ``files`` under one prefix and imports them, waiting for the job to complete."""
    for key, body in files.items():
        s3.put_object(Bucket=bucket, Key=f"src/{batch}/{key}", Body=body)
    job = None
    for attempt in range(10):
        try:
            job = mi.start_dicom_import_job(
                jobName=ctx.unique_name("sim2real-ahi-job-"), datastoreId=store, dataAccessRoleArn=arn,
                clientToken=str(uuid.uuid4()), inputS3Uri=f"s3://{bucket}/src/{batch}/",
                outputS3Uri=f"s3://{bucket}/results/{batch}/")["jobId"]
            break
        except ClientError as exc:
            # A role made moments ago can be refused until HealthImaging can assume it.
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))

    def finished():
        return _poll(ctx, lambda: mi.get_dicom_import_job(datastoreId=store, jobId=job)["jobProperties"],
                     lambda p: p["jobStatus"] in ("COMPLETED", "FAILED"), "import job terminal", 900)

    ctx.on_cleanup(finished)
    props = finished()
    assert props["jobStatus"] == "COMPLETED", f"import {batch} ended {props['jobStatus']!r}: {props!r}"


def _of_patient(patient: str) -> dict:
    return {"filters": [{"operator": "EQUAL", "values": [{"DICOMPatientId": patient}]}]}


def _listed(ctx, mi, store: str, criteria: dict, count: int) -> list:
    """The search's summaries once it lists ``count`` ACTIVE image sets."""
    return _poll(
        ctx,
        lambda: mi.search_image_sets(datastoreId=store, searchCriteria=criteria, maxResults=50)[
            "imageSetsMetadataSummaries"],
        lambda rows: len(rows) == count,
        f"{count} image sets listed",
    )


def _id(summary: dict) -> str:
    value = summary["imageSetId"]
    assert _HEX32.fullmatch(value), f"imageSetId of {len(value)} chars is not 32 lowercase hex digits"
    return value


def _rename(ctx, mi, store: str, image_set: str, name: str) -> None:
    """Applies a PatientName update to version 1 and waits for version 2 to be ACTIVE."""
    change = {"SchemaVersion": 1.1, "Patient": {"DICOM": {"PatientName": name}}}
    mi.update_image_set_metadata(
        datastoreId=store, imageSetId=image_set, latestVersionId="1",
        updateImageSetMetadataUpdates={"DICOMUpdates": {"updatableAttributes": json.dumps(change).encode()}})
    _poll(ctx, lambda: mi.get_image_set(datastoreId=store, imageSetId=image_set),
          lambda g: g["imageSetState"] == "ACTIVE" and g["versionId"] == "2", "version 2 ACTIVE")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListImageSetVersions refuses a nextToken that SearchImageSets issued with ValidationException,
    and the token it issued itself for the image set still returns the remaining version.

    Reference: https://docs.aws.amazon.com/healthimaging/latest/APIReference/API_ListImageSetVersions.html
    """
    mi = ctx.client("medical-imaging")
    s3, bucket, arn, store = _store_with_importer(ctx, mi)
    patient = ctx.unique_name("sim2real-pt-")
    _import(ctx, mi, s3, bucket, arn, store, "pair",
            {"one.dcm": _dicom(patient, "One^Study"), "two.dcm": _dicom(patient, "Two^Study")})
    criteria = _of_patient(patient)
    target = sorted(_id(s) for s in _listed(ctx, mi, store, criteria, 2))[0]
    _rename(ctx, mi, store, target, "Edited^Study")

    foreign = mi.search_image_sets(datastoreId=store, searchCriteria=criteria, maxResults=1).get("nextToken")
    assert foreign, "a one-row search page of two matches carried no nextToken"
    head = _poll(
        ctx,
        lambda: mi.list_image_set_versions(datastoreId=store, imageSetId=target, maxResults=1),
        lambda r: bool(r.get("nextToken")),
        "a version-listing nextToken over two versions",
    )

    got = _refused(lambda: mi.list_image_set_versions(
        datastoreId=store, imageSetId=target, maxResults=1, nextToken=foreign))
    expected = (
        "ValidationException",
        "Pagination token exception in operation 'ListImageSetResourceVersions': "
        "filter parameters changed in the request",
    )
    assert got == expected, f"a search token in a version listing answered {got!r}"

    tail = mi.list_image_set_versions(
        datastoreId=store, imageSetId=target, maxResults=1, nextToken=head["nextToken"])
    rows = head["imageSetPropertiesList"] + tail["imageSetPropertiesList"]
    versions = sorted(r["versionId"] for r in rows)
    assert versions == ["1", "2"], f"the issued token paged versions {versions!r}, expected ['1', '2']"
    assert {r["imageSetId"] for r in rows} == {target}, "a version of another image set was listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
