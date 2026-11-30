"""publish-layer-version-multiline-s3-object-version-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'publish-layer-version-multiline-s3-object-version-rejected'
GROUP = 'layers'
SERVICES = ['lambda', 's3']

KEY = "layers/greeting.zip"


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in files.items():
            zf.writestr(path, text)
    return buf.getvalue()


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _layer_versions(lam, layer: str) -> list:
    numbers, marker = [], None
    while True:
        kwargs = {"LayerName": layer}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_layer_versions(**kwargs)
        numbers += [v["Version"] for v in page.get("LayerVersions", [])]
        marker = page.get("NextMarker")
        if not marker:
            return numbers


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """PublishLayerVersion refuses an S3ObjectVersion holding a line break and publishes nothing,
    while a real version id publishes exactly that object version's bytes, not the latest one.
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-lyrsrc-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first = _zip({"python/greeting.py": "WORD = 'first'\n"})
    second = _zip({"python/greeting.py": "WORD = 'second, longer'\n"})
    v1 = s3.put_object(Bucket=bucket, Key=KEY, Body=first)["VersionId"]
    v2 = s3.put_object(Bucket=bucket, Key=KEY, Body=second)["VersionId"]
    assert v1 and v2 and v1 != v2, f"the versioned bucket returned version ids {v1!r} and {v2!r}"

    layer = ctx.unique_name("sim2real-behav-s3lyr-")
    ctx.on_cleanup(_teardown(lambda: [lam.delete_layer_version(LayerName=layer, VersionNumber=n)
                                      for n in _layer_versions(lam, layer)],
                             "ResourceNotFoundException"))

    split = f"{v1[:6]}\n{v1[6:]}"
    got = _refusal(lambda: lam.publish_layer_version(
        LayerName=layer, Description="sim2real layer from a pinned object version",
        Content={"S3Bucket": bucket, "S3Key": KEY, "S3ObjectVersion": split}))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{split}' at 'content.s3ObjectVersion' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: .*",
    )
    assert got == expected, f"a multi-line object version was answered {got!r}, expected {expected!r}"
    assert _layer_versions(lam, layer) == [], "the refused publish still created a layer version"

    published = lam.publish_layer_version(
        LayerName=layer, Description="sim2real layer from a pinned object version",
        Content={"S3Bucket": bucket, "S3Key": KEY, "S3ObjectVersion": v1})
    assert published["Version"] == 1, f"the first accepted publish minted version {published['Version']!r}"

    read = lam.get_layer_version(LayerName=layer, VersionNumber=published["Version"])
    content = read["Content"]
    assert (content["CodeSha256"], content["CodeSize"]) == (_sha256_b64(first), len(first)), (
        f"the layer holds {content['CodeSize']!r} bytes hashing to {content['CodeSha256']!r}; "
        f"the pinned first object version is {len(first)} bytes hashing to {_sha256_b64(first)!r}"
    )
    assert content["CodeSha256"] != _sha256_b64(second), (
        "the layer was built from the latest object version instead of the pinned one"
    )
    assert _layer_versions(lam, layer) == [1], (
        f"the layer lists versions {_layer_versions(lam, layer)!r}, expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
