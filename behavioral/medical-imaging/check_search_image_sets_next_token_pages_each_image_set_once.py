"""search-image-sets-next-token-pages-each-image-set-once."""
from __future__ import annotations

import json
import re
import struct
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-image-sets-next-token-pages-each-image-set-once"
GROUP = "pagination"
SERVICES = ["medical-imaging"]

_EXPLICIT_VR_LE = "1.2.840.10008.1.2.1"
_SECONDARY_CAPTURE = "1.2.840.10008.5.1.4.1.1.7"
_LONG_LENGTH_VRS = frozenset({"OB", "OW", "OF", "SQ", "UT", "UN"})
# A new datastore can stay CREATING for several minutes before it turns ACTIVE.
_PROVISION_WAIT_S = 900.0
_STUDIES = 3
_IMAGE_SET_ID = re.compile(r"[0-9a-f]{32}")
# One result per page needs _STUDIES + 1 pages at most; the loop stops a little past that.
_PAGE_LIMIT = _STUDIES + 3


def _uid() -> str:
    """A DICOM UID under the UUID-derived 2.25 root."""
    return f"2.25.{uuid.uuid4().int}"


def _element(tag: int, vr: str, raw: bytes) -> bytes:
    if len(raw) % 2:
        raw += b"\x00" if vr in ("UI", "OB") else b" "
    head = struct.pack("<HH", tag >> 16, tag & 0xFFFF) + vr.encode("ascii")
    if vr in _LONG_LENGTH_VRS:
        return head + struct.pack("<HI", 0, len(raw)) + raw
    return head + struct.pack("<H", len(raw)) + raw


def _ushort(value: int) -> bytes:
    return struct.pack("<H", value)


def _part10(patient_id: str, study: str, series: str, sop: str) -> bytes:
    """One 8x8 8-bit monochrome secondary-capture instance as a DICOM Part 10 file."""
    meta = b"".join(
        _element(t, vr, v)
        for t, vr, v in (
            (0x00020001, "OB", b"\x00\x01"),
            (0x00020002, "UI", _SECONDARY_CAPTURE.encode()),
            (0x00020003, "UI", sop.encode()),
            (0x00020010, "UI", _EXPLICIT_VR_LE.encode()),
            (0x00020012, "UI", _uid().encode()),
        )
    )
    group_length = _element(0x00020000, "UL", struct.pack("<I", len(meta)))
    body = b"".join(
        _element(t, vr, v)
        for t, vr, v in (
            (0x00080016, "UI", _SECONDARY_CAPTURE.encode()),
            (0x00080018, "UI", sop.encode()),
            (0x00080020, "DA", b"20230615"),
            (0x00080030, "TM", b"101500"),
            (0x00080060, "CS", b"OT"),
            (0x00100010, "PN", b"Paging^Subject"),
            (0x00100020, "LO", patient_id.encode()),
            (0x0020000D, "UI", study.encode()),
            (0x0020000E, "UI", series.encode()),
            (0x00200011, "IS", b"1"),
            (0x00200013, "IS", b"1"),
            (0x00280002, "US", _ushort(1)),
            (0x00280004, "CS", b"MONOCHROME2"),
            (0x00280010, "US", _ushort(8)),
            (0x00280011, "US", _ushort(8)),
            (0x00280100, "US", _ushort(8)),
            (0x00280101, "US", _ushort(8)),
            (0x00280102, "US", _ushort(7)),
            (0x00280103, "US", _ushort(0)),
            (0x7FE00010, "OW", bytes(range(64))),
        )
    )
    return b"\x00" * 128 + b"DICM" + group_length + meta + body


def _wait_for(read, done, what: str, ctx, wait_s: float = _PROVISION_WAIT_S):
    """Polls ``read()`` until ``done(value)``, backing off from 1 s, inside the check's time left."""
    left = ctx.time_left()
    budget_s = min(wait_s, left - 20) if left else wait_s
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _delete_image_set(mi, ds: str, image_set: str) -> None:
    try:
        mi.delete_image_set(datastoreId=ds, imageSetId=image_set)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(10):
        try:
            state = mi.get_image_set(datastoreId=ds, imageSetId=image_set)["imageSetState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETED":
            return
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"image set still {state!r} after its delete")


def _delete_datastore(mi, ds: str, ctx) -> None:
    """Deletes the datastore once its image sets are gone; a conflict or throttle is waited out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (left - 5 if left else 120)
    for attempt in range(10):
        try:
            mi.delete_datastore(datastoreId=ds)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A throttled delete may report a comma-joined code naming the throttle twice.
            codes = {part.strip() for part in code.split(",")}
            if not codes & {"ConflictException", "ThrottlingException"} or attempt == 9:
                raise
        if time.monotonic() > deadline:
            raise AssertionError("datastore delete still refused when the cleanup time ran out")
        time.sleep(min(2 ** attempt, 16))


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"{len(errors)} object(s) not deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _job_terminal(mi, ds: str, job: str, ctx) -> dict:
    return _wait_for(
        lambda: mi.get_dicom_import_job(datastoreId=ds, jobId=job)["jobProperties"],
        lambda p: p["jobStatus"] in ("COMPLETED", "FAILED"),
        "import job terminal status",
        ctx,
    )


def _import_studies(ctx, mi, patient_id: str, studies: int) -> str:
    """A new ACTIVE datastore holding ``studies`` single-instance image sets of one patient."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = mi.create_datastore(
        datastoreName=ctx.unique_name("sim2real-ahi-page-"),
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["datastoreId"]
    ctx.on_cleanup(lambda: _delete_datastore(mi, ds, ctx))

    bucket = ctx.unique_name("sim2real-ahi-src-").lower()
    # CreateBucket takes no LocationConstraint in us-east-1, the S3 default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_bucket_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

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
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/report/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="ahi-import", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="ahi-import"))

    for n in range(studies):
        blob = _part10(patient_id, _uid(), _uid(), _uid())
        s3.put_object(Bucket=bucket, Key=f"dicom/study-{n}.dcm", Body=blob)

    _wait_for(
        lambda: mi.get_datastore(datastoreId=ds)["datastoreProperties"]["datastoreStatus"],
        lambda s: s == "ACTIVE",
        "datastore ACTIVE",
        ctx,
    )
    job = None
    for attempt in range(10):
        try:
            job = mi.start_dicom_import_job(
                jobName=ctx.unique_name("sim2real-ahi-job-"),
                datastoreId=ds,
                dataAccessRoleArn=role_arn,
                clientToken=str(uuid.uuid4()),
                inputS3Uri=f"s3://{bucket}/dicom/",
                outputS3Uri=f"s3://{bucket}/report/",
            )["jobId"]
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by the service.
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _job_terminal(mi, ds, job, ctx))
    props = _job_terminal(mi, ds, job, ctx)
    assert props["jobStatus"] == "COMPLETED", f"import job ended {props['jobStatus']!r}: {props!r}"
    return ds


def _image_set_id(summary: dict) -> str:
    """The imageSetId of one listed image set, which HealthImaging mints as 32 lowercase hex digits."""
    value = summary["imageSetId"]
    assert _IMAGE_SET_ID.fullmatch(value), f"imageSetId of {len(value)} chars is not 32 hex digits"
    return value


def _by_patient(patient_id: str) -> dict:
    return {"filters": [{"operator": "EQUAL", "values": [{"DICOMPatientId": patient_id}]}]}


def _settled_search(ctx, mi, ds: str, criteria: dict, expect: int) -> dict:
    """A single-page search once two consecutive reads list the same ``expect`` image sets alike."""
    seen = []

    def read():
        page = mi.search_image_sets(datastoreId=ds, searchCriteria=criteria, maxResults=50)
        seen.append([(s["imageSetId"], s["updatedAt"]) for s in page["imageSetsMetadataSummaries"]])
        return page

    return _wait_for(
        read,
        lambda r: len(seen) > 1 and len(seen[-1]) == expect and seen[-1] == seen[-2],
        f"{expect} image sets listed alike by two consecutive searches",
        ctx,
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following SearchImageSets nextToken one result at a time visits every matching image set
    exactly once, newest updatedAt first, and the last page carries no nextToken.

    Reference: https://docs.aws.amazon.com/healthimaging/latest/APIReference/API_SearchImageSets.html
    """
    mi = ctx.client("medical-imaging")
    patient_id = ctx.unique_name("sim2real-pt-")
    ds = _import_studies(ctx, mi, patient_id, _STUDIES)
    criteria = _by_patient(patient_id)

    whole = _settled_search(ctx, mi, ds, criteria, _STUDIES)
    own = {_image_set_id(s) for s in whole["imageSetsMetadataSummaries"]}
    for image_set in sorted(own):
        ctx.on_cleanup(lambda i=image_set: _delete_image_set(mi, ds, i))
    own_ix = {s["imageSetId"]: n for n, s in enumerate(whole["imageSetsMetadataSummaries"])}
    assert len(own) == _STUDIES, f"expected {_STUDIES} distinct image sets, got {len(own)}"
    assert "nextToken" not in whole, "a page holding every match still returned a nextToken"
    for image_set in sorted(own):
        _wait_for(
            lambda i=image_set: mi.get_image_set(datastoreId=ds, imageSetId=i),
            lambda r: r["imageSetState"] == "ACTIVE" and r["imageSetWorkflowStatus"] == "IMPORTED",
            "image set ACTIVE and IMPORTED",
            ctx,
        )
    whole = _settled_search(ctx, mi, ds, criteria, _STUDIES)
    expected = [_image_set_id(s) for s in whole["imageSetsMetadataSummaries"]]
    assert set(expected) == own, "the image sets listed changed while they settled"

    visited, stamps, token = [], [], None
    for _ in range(_PAGE_LIMIT):
        kwargs = {"nextToken": token} if token else {}
        page = mi.search_image_sets(datastoreId=ds, searchCriteria=criteria, maxResults=1, **kwargs)
        rows = page["imageSetsMetadataSummaries"]
        assert len(rows) <= 1, f"maxResults=1 returned {len(rows)} summaries on one page"
        visited += [_image_set_id(r) for r in rows]
        stamps += [r["updatedAt"] for r in rows]
        token = page.get("nextToken")
        if not token:
            break

    assert not token, f"the page after {len(visited)} results still carried a nextToken"

    assert len(visited) == len(set(visited)), f"an image set repeated across pages: {visited!r}"
    assert set(visited) == own, (
        f"paging visited {len(set(visited))} of {len(own)} image sets; "
        f"missing {len(own - set(visited))}, unexpected {len(set(visited) - own)}; "
        f"rows={[own_ix.get(v) for v in visited]!r} stamps={stamps!r} "
        f"whole={[(own_ix[s['imageSetId']], s['updatedAt']) for s in whole['imageSetsMetadataSummaries']]!r}"
    )
    assert visited == expected, (
        f"paged order {[own_ix[v] for v in visited]!r} differs from the single-page order "
        f"{[own_ix[v] for v in expected]!r}"
    )
    assert all(a >= b for a, b in zip(stamps, stamps[1:])), (
        f"pages not in non-increasing updatedAt: {stamps!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
