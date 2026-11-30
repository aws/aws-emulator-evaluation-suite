"""upload-part-xxhash3-part-checksums-compose-the-object-checksum."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-xxhash3-part-checksums-compose-the-object-checksum"
GROUP = "multipart_checksums"
SERVICES = ["s3"]

_MIB = 1024 * 1024


def _xxh3(data: bytes) -> bytes:
    return XXHash.compute_xxhash3_64(data)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _make_bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _empty_and_delete(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPart with ChecksumAlgorithm XXHASH3 stores each part's XXH3-64 and lists it; the
    completed object's checksum is the XXH3-64 of the joined part digests, plus the part count.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpxxh3-")
    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "exports/ledger-2.bin"
    parts = [bytes(range(251)) * (5 * _MIB // 251 + 1), b"closing-batch:" + b"z" * 4096]
    parts[0] = parts[0][: 5 * _MIB]
    raw_digests = [_xxh3(p) for p in parts]

    created = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="XXHASH3")
    upload_id = created["UploadId"]
    ctx.on_cleanup(lambda: _abort(s3, bucket, key, upload_id))
    assert created.get("ChecksumAlgorithm") == "XXHASH3", (
        f"CreateMultipartUpload answered ChecksumAlgorithm={created.get('ChecksumAlgorithm')!r}"
    )
    assert created.get("ChecksumType") == "COMPOSITE", (
        f"an XXHASH3 upload answered ChecksumType={created.get('ChecksumType')!r}, want 'COMPOSITE'"
    )

    completed_parts = []
    for number, (body, raw) in enumerate(zip(parts, raw_digests), start=1):
        resp = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=body,
            ChecksumAlgorithm="XXHASH3",
        )
        assert resp.get("ChecksumXXHASH3") == _b64(raw), (
            f"UploadPart {number} returned ChecksumXXHASH3={resp.get('ChecksumXXHASH3')!r}; "
            f"the XXH3-64 of its {len(body)} bytes is {_b64(raw)!r}"
        )
        completed_parts.append(
            {"PartNumber": number, "ETag": resp["ETag"], "ChecksumXXHASH3": resp["ChecksumXXHASH3"]}
        )

    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)
    assert listed.get("ChecksumAlgorithm") == "XXHASH3", (
        f"ListParts names ChecksumAlgorithm={listed.get('ChecksumAlgorithm')!r}"
    )
    stored = [(p["PartNumber"], p.get("ChecksumXXHASH3"), p["Size"]) for p in listed["Parts"]]
    want = [(n, _b64(r), len(b)) for n, (b, r) in enumerate(zip(parts, raw_digests), start=1)]
    assert stored == want, f"ListParts returned {stored!r}, want {want!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": completed_parts}
    )

    composite = f"{_b64(_xxh3(b''.join(raw_digests)))}-{len(parts)}"
    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head.get("ChecksumXXHASH3") == composite, (
        f"HeadObject returned ChecksumXXHASH3={head.get('ChecksumXXHASH3')!r}; the XXH3-64 of the "
        f"concatenated part digests is {composite!r}"
    )
    assert head.get("ChecksumType") == "COMPOSITE", (
        f"HeadObject returned ChecksumType={head.get('ChecksumType')!r}, want 'COMPOSITE'"
    )
    assert head["ContentLength"] == sum(len(p) for p in parts), (
        f"the object is {head['ContentLength']} bytes, want {sum(len(p) for p in parts)}"
    )

    second = s3.head_object(Bucket=bucket, Key=key, PartNumber=2, ChecksumMode="ENABLED")
    assert second.get("ChecksumXXHASH3") == _b64(raw_digests[1]), (
        f"HeadObject of part 2 returned ChecksumXXHASH3={second.get('ChecksumXXHASH3')!r}, "
        f"want that part's own {_b64(raw_digests[1])!r}"
    )

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=key, ObjectAttributes=["Checksum", "ObjectParts"]
    )
    per_part = [(p["PartNumber"], p.get("ChecksumXXHASH3")) for p in attrs["ObjectParts"]["Parts"]]
    assert per_part == [(n, _b64(r)) for n, r in enumerate(raw_digests, start=1)], (
        f"GetObjectAttributes listed part checksums {per_part!r}"
    )
    assert attrs["Checksum"].get("ChecksumXXHASH3") == composite.rsplit("-", 1)[0], (
        f"GetObjectAttributes returned Checksum {attrs['Checksum']!r}, want the composite digest "
        f"{composite.rsplit('-', 1)[0]!r}"
    )


def _abort(s3, bucket: str, key: str, upload_id: str) -> None:
    """Abort the upload; one already completed or aborted answers NoSuchUpload."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
