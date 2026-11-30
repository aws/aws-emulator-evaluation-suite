"""get-image-frame-of-deleted-image-set-rejected."""
from __future__ import annotations

import gzip
import json
import re
import struct
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-image-frame-of-deleted-image-set-rejected"
GROUP = "data-plane"
SERVICES = ["medical-imaging"]

# Explicit VR Little Endian: these VRs carry a reserved pair and a 4-byte length.
_LONG_VRS = {"OB", "OW", "SQ", "UN", "UT"}
_SECONDARY_CAPTURE = "1.2.840.10008.5.1.4.1.1.7"
_EXPLICIT_LE = "1.2.840.10008.1.2.1"
# DatastoreId, ImageSetId and ImageFrameId all share this model pattern.
_ID_SHAPE = re.compile(r"[0-9a-z]{32}")


def _uid() -> str:
    """A UUID-derived DICOM UID under the 2.25 root."""
    return "2.25." + str(uuid.uuid4().int)


def _encode(elements) -> bytes:
    out = bytearray()
    for (group, element), vr, value in elements:
        if isinstance(value, str):
            value = value.encode("ascii")
        if len(value) % 2:
            value += b"\x00" if vr in ("UI", "OB") else b" "
        out += struct.pack("<HH", group, element) + vr.encode("ascii")
        if vr in _LONG_VRS:
            out += b"\x00\x00" + struct.pack("<I", len(value))
        else:
            out += struct.pack("<H", len(value))
        out += value
    return bytes(out)


def _dicom_file(patient_id: str, study: str, series: str, instance: str, side: int) -> bytes:
    """One single-frame 8-bit MONOCHROME2 secondary-capture instance as a Part 10 file."""
    pixels = bytes((i * 7) % 256 for i in range(side * side))
    us = lambda n: struct.pack("<H", n)  # noqa: E731
    group2 = _encode([
        ((0x0002, 0x0001), "OB", b"\x00\x01"),
        ((0x0002, 0x0002), "UI", _SECONDARY_CAPTURE),
        ((0x0002, 0x0003), "UI", instance),
        ((0x0002, 0x0010), "UI", _EXPLICIT_LE),
        ((0x0002, 0x0012), "UI", "2.25.1"),
    ])
    header = _encode([((0x0002, 0x0000), "UL", struct.pack("<I", len(group2)))]) + group2
    body = _encode([
        ((0x0008, 0x0016), "UI", _SECONDARY_CAPTURE),
        ((0x0008, 0x0018), "UI", instance),
        ((0x0008, 0x0020), "DA", "20250315"),
        ((0x0008, 0x0060), "CS", "OT"),
        ((0x0010, 0x0010), "PN", "Doe^Jane"),
        ((0x0010, 0x0020), "LO", patient_id),
        ((0x0020, 0x000D), "UI", study),
        ((0x0020, 0x000E), "UI", series),
        ((0x0020, 0x0011), "IS", "1"),
        ((0x0020, 0x0013), "IS", "1"),
        ((0x0028, 0x0002), "US", us(1)),
        ((0x0028, 0x0004), "CS", "MONOCHROME2"),
        ((0x0028, 0x0010), "US", us(side)),
        ((0x0028, 0x0011), "US", us(side)),
        ((0x0028, 0x0100), "US", us(8)),
        ((0x0028, 0x0101), "US", us(8)),
        ((0x0028, 0x0102), "US", us(7)),
        ((0x0028, 0x0103), "US", us(0)),
        ((0x7FE0, 0x0010), "OB", pixels),
    ])
    return b"\x00" * 128 + b"DICM" + header + body


def _codestream_geometry(blob: bytes) -> tuple:
    """(width, height, components, Ssiz of component 0) read from the SIZ marker of the
    codestream inside a JP2 file's jp2c box."""
    assert blob[:12] == b"\x00\x00\x00\x0cjP  \r\n\x87\n", f"frame lacks the JP2 signature box: {blob[:12].hex()}"
    at, code = 0, None
    while at + 8 <= len(blob):
        size, kind = struct.unpack(">I4s", blob[at:at + 8])
        head = 8
        if size == 1:
            (size,) = struct.unpack(">Q", blob[at + 8:at + 16])
            head = 16
        elif size == 0:
            size = len(blob) - at
        assert size >= head, f"JP2 box {kind!r} at offset {at} has length {size}"
        if kind == b"jp2c":
            code = blob[at + head:at + size]
            break
        at += size
    assert code is not None, "the JP2 file holds no jp2c codestream box"
    assert code[:4] == b"\xff\x4f\xff\x51", f"codestream does not open with SOC then SIZ markers: {code[:4].hex()}"
    xsiz, ysiz, xosiz, yosiz = struct.unpack(">IIII", code[8:24])
    (csiz,) = struct.unpack(">H", code[40:42])
    return xsiz - xosiz, ysiz - yosiz, csiz, code[42]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _paced(call, *, also: tuple = ()):
    """Run ``call``, backing off on a throttle (or a code in ``also``); at most 10 attempts."""
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            slow = "Throttling" in code or "TooManyRequests" in code or code in also
            if not slow or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"objects left in the import bucket: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_datastore(mi, datastore_id: str) -> None:
    """Delete the data store unless it is already deleting."""
    status = mi.get_datastore(datastoreId=datastore_id)["datastoreProperties"]["datastoreStatus"]
    if status not in ("DELETING", "DELETED"):
        _paced(lambda: mi.delete_datastore(datastoreId=datastore_id), also=("ConflictException",))


def _drop_image_set(mi, datastore_id: str, image_set_id: str) -> None:
    """Delete the image set unless it or its data store is already going, then wait for DELETED."""
    store = mi.get_datastore(datastoreId=datastore_id)["datastoreProperties"]["datastoreStatus"]
    if store in ("DELETING", "DELETED"):
        return

    def state():
        try:
            return mi.get_image_set(datastoreId=datastore_id, imageSetId=image_set_id)["imageSetState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    if state() not in ("DELETED", "GONE"):
        _paced(lambda: mi.delete_image_set(datastoreId=datastore_id, imageSetId=image_set_id),
               also=("ConflictException",))
    _until(state, lambda s: s in ("DELETED", "GONE"), "image set deletion", 120)


def _imported_image_set(ctx, mi) -> dict:
    """Create a data store, import one generated DICOM instance into it, return its ids."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-ahi-src").lower()
    # us-east-1 is the one Region whose CreateBucket refuses an explicit LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    role = ctx.unique_name("sim2real-ahi-import")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "medical-imaging.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="dicom-import", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="dicom-import"), "NoSuchEntity"))

    name, token = ctx.unique_name("sim2real-ahi-ds"), str(uuid.uuid4())
    datastore_id = _paced(lambda: mi.create_datastore(
        datastoreName=name, clientToken=token, tags={"sim2real": CHECK}))["datastoreId"]
    assert _ID_SHAPE.fullmatch(datastore_id), f"CreateDatastore returned a {len(datastore_id)}-char id off the model pattern"
    ctx.on_cleanup(_teardown(lambda d=datastore_id: _drop_datastore(mi, d), "ResourceNotFoundException"))
    _until(lambda: mi.get_datastore(datastoreId=datastore_id)["datastoreProperties"]["datastoreStatus"],
           lambda s: s == "ACTIVE", "data store ACTIVE", 300)

    patient_id = ctx.unique_name("pt")
    study, series, instance = _uid(), _uid(), _uid()
    s3.put_object(Bucket=bucket, Key="dicom/one.dcm",
                  Body=_dicom_file(patient_id, study, series, instance, 8))

    # fixed-wait: IAM exposes no condition showing the new role is assumable; the retry below decides.
    time.sleep(10)
    pause = 2.0
    for attempt in range(10):
        try:
            job_id = mi.start_dicom_import_job(
                datastoreId=datastore_id, dataAccessRoleArn=role_arn, clientToken=str(uuid.uuid4()),
                jobName=ctx.unique_name("sim2real-ahi-job"),
                inputS3Uri=f"s3://{bucket}/dicom/", outputS3Uri=f"s3://{bucket}/results/")["jobId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException") \
                    or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    assert re.fullmatch(r"[0-9a-z]{1,32}", job_id), f"StartDICOMImportJob returned a {len(job_id)}-char job id off the model pattern"
    job = _until(lambda: mi.get_dicom_import_job(datastoreId=datastore_id, jobId=job_id)["jobProperties"],
                 lambda j: j["jobStatus"] not in ("SUBMITTED", "IN_PROGRESS"), "import job end", 900)
    assert job["jobStatus"] == "COMPLETED", f"import job ended {job['jobStatus']!r}: {job.get('message')!r}"

    found = _until(
        lambda: mi.search_image_sets(datastoreId=datastore_id, searchCriteria={"filters": [
            {"operator": "EQUAL", "values": [{"DICOMPatientId": patient_id}]}]})["imageSetsMetadataSummaries"],
        lambda rows: len(rows) > 0, "imported image set searchable", 120)
    assert len(found) == 1, f"one instance should give one image set, search found {len(found)}"
    image_set_id = found[0]["imageSetId"]
    assert _ID_SHAPE.fullmatch(image_set_id), f"SearchImageSets returned a {len(image_set_id)}-char image set id off the model pattern"
    ctx.on_cleanup(_teardown(lambda d=datastore_id, i=image_set_id: _drop_image_set(mi, d, i),
                             "ResourceNotFoundException"))
    blob = mi.get_image_set_metadata(datastoreId=datastore_id, imageSetId=image_set_id)
    metadata = json.loads(gzip.decompress(blob["imageSetMetadataBlob"].read()))
    frames = [f["ID"] for s in metadata["Study"]["Series"].values()
              for inst in s["Instances"].values() for f in inst.get("ImageFrames", [])]
    assert len(frames) == 1, f"one single-frame instance should give one frame, metadata lists {len(frames)}"
    assert _ID_SHAPE.fullmatch(frames[0]), f"the metadata's frame id has {len(frames[0])} chars, off the model pattern"
    return {"datastore_id": datastore_id, "image_set_id": image_set_id, "frame_id": frames[0],
            "patient_id": patient_id}


def _release(mi, got: dict) -> None:
    """Delete the image set, then its data store, inside the check's own time budget."""
    _drop_image_set(mi, got["datastore_id"], got["image_set_id"])
    _drop_datastore(mi, got["datastore_id"])


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once its image set is deleted, a frame GetImageFrame served moments earlier is refused,
    and GetImageSet, its version listing and a metadata update on the dead id are refused as not found.
    """
    mi = ctx.client("medical-imaging")
    got = _imported_image_set(ctx, mi)
    ds, img, frame_id = got["datastore_id"], got["image_set_id"], got["frame_id"]
    where = {"datastoreId": ds, "imageSetId": img, "imageFrameInformation": {"imageFrameId": frame_id}}

    served = mi.get_image_frame(**where)["imageFrameBlob"].read()
    geometry = _codestream_geometry(served)
    assert geometry == (8, 8, 1, 7), \
        f"the live frame should decode as the uploaded 8x8 single-component unsigned 8-bit image, got {geometry!r}"
    version = mi.get_image_set(datastoreId=ds, imageSetId=img)["versionId"]

    _drop_image_set(mi, ds, img)

    refused = _refusal(lambda: mi.get_image_frame(**where))
    gone = "Requested ImageSet resource or its version does not exist."
    assert refused == ("ResourceNotFoundException", gone), f"frame of a deleted image set answered {refused!r}"

    listed = _refusal(lambda: mi.list_image_set_versions(datastoreId=ds, imageSetId=img))
    assert listed == ("ResourceNotFoundException", gone), f"versions of a deleted image set answered {listed!r}"

    read = _refusal(lambda: mi.get_image_set(datastoreId=ds, imageSetId=img))
    assert read == ("ResourceNotFoundException", gone), f"GetImageSet of a deleted image set answered {read!r}"

    rename = json.dumps({"SchemaVersion": 1.1, "Patient": {"DICOM": {"PatientName": "Roe^Ann"}}})
    updated = _refusal(lambda: mi.update_image_set_metadata(
        datastoreId=ds, imageSetId=img, latestVersionId=version,
        updateImageSetMetadataUpdates={"DICOMUpdates": {"updatableAttributes": rename.encode()}}))
    assert updated == ("ResourceNotFoundException", gone), \
        f"a metadata update on a deleted image set answered {updated!r}"

    _release(mi, got)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
