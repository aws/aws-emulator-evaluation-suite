"""upload-part-sha1-checksums-compose-into-a-composite-object-checksum."""

from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-sha1-checksums-compose-into-a-composite-object-checksum"
GROUP = "data_integrity"
SERVICES = ["s3"]

_KEY = "archive/volume.bin"
# The first part sits at the 5 MiB minimum for a non-final part; the last part may be smaller.
_PARTS = [bytes(range(256)) * (5 * 1024 * 1024 // 256), b"tail-of-the-volume:" * 900]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each SHA1 part checksum is the digest of that part's bytes, and the completed object's SHA1 is
    the composite: the SHA1 of the concatenated part digests suffixed with the part count.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sha1mp-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    upload = s3.create_multipart_upload(Bucket=bucket, Key=_KEY, ChecksumAlgorithm="SHA1")
    upload_id = upload["UploadId"]
    ctx.on_cleanup(
        _teardown(
            lambda u=upload_id: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=u),
            "NoSuchUpload",
            "NoSuchBucket",
        )
    )
    assert upload.get("ChecksumAlgorithm") == "SHA1", (
        f"CreateMultipartUpload reported ChecksumAlgorithm {upload.get('ChecksumAlgorithm')!r}"
    )

    digests = [hashlib.sha1(p).digest() for p in _PARTS]
    completed = []
    for number, (part, digest) in enumerate(zip(_PARTS, digests), start=1):
        resp = s3.upload_part(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=number, Body=part,
            ChecksumAlgorithm="SHA1",
        )
        assert resp.get("ChecksumSHA1") == _b64(digest), (
            f"UploadPart {number} returned ChecksumSHA1 {resp.get('ChecksumSHA1')!r}, "
            f"expected {_b64(digest)!r}"
        )
        completed.append({"PartNumber": number, "ETag": resp["ETag"], "ChecksumSHA1": _b64(digest)})

    listed = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    seen = [(p["PartNumber"], p.get("ChecksumSHA1"), p["Size"]) for p in listed.get("Parts", [])]
    want = [(n, _b64(d), len(p)) for n, (p, d) in enumerate(zip(_PARTS, digests), start=1)]
    assert seen == want, f"ListParts reported {seen!r}, expected {want!r}"

    composite = f"{_b64(hashlib.sha1(b''.join(digests)).digest())}-{len(_PARTS)}"
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload={"Parts": completed}
    )
    assert done.get("ChecksumSHA1") == composite, (
        f"CompleteMultipartUpload returned ChecksumSHA1 {done.get('ChecksumSHA1')!r}, "
        f"expected {composite!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=_KEY, ChecksumMode="ENABLED")
    assert head.get("ChecksumSHA1") == composite, (
        f"HeadObject returned ChecksumSHA1 {head.get('ChecksumSHA1')!r}, expected {composite!r}"
    )
    assert head.get("ChecksumType") == "COMPOSITE", (
        f"HeadObject ChecksumType {head.get('ChecksumType')!r}, expected 'COMPOSITE'"
    )
    assert head["ContentLength"] == sum(len(p) for p in _PARTS), (
        f"HeadObject ContentLength {head['ContentLength']!r}, expected {sum(len(p) for p in _PARTS)!r}"
    )

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=_KEY, ObjectAttributes=["Checksum", "ObjectParts"]
    )
    parts = attrs.get("ObjectParts", {})
    assert parts.get("TotalPartsCount") == len(_PARTS), (
        f"GetObjectAttributes TotalPartsCount {parts.get('TotalPartsCount')!r}, expected {len(_PARTS)}"
    )
    per_part = [(p["PartNumber"], p.get("ChecksumSHA1")) for p in parts.get("Parts", [])]
    assert per_part == [(n, _b64(d)) for n, d in enumerate(digests, start=1)], (
        f"GetObjectAttributes part checksums were {per_part!r}"
    )
    # The object-level attribute omits the "-<parts>" suffix that HeadObject carries.
    whole = attrs.get("Checksum", {})
    assert whole.get("ChecksumSHA1") == composite.split("-")[0], (
        f"GetObjectAttributes Checksum was {whole!r}, expected ChecksumSHA1 {composite.split('-')[0]!r}"
    )

    second = s3.get_object(Bucket=bucket, Key=_KEY, PartNumber=2, ChecksumMode="ENABLED")
    body = second["Body"].read()
    assert body == _PARTS[1], f"GetObject PartNumber=2 returned {len(body)} bytes not equal to part 2"
    assert second.get("ChecksumSHA1") == _b64(digests[1]), (
        f"GetObject PartNumber=2 returned ChecksumSHA1 {second.get('ChecksumSHA1')!r}, "
        f"expected {_b64(digests[1])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
