"""layer-content-survives-deletion-of-its-source-object."""

from __future__ import annotations

import base64
import hashlib
import io
import sys
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-content-survives-deletion-of-its-source-object"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A layer version copies its S3 source at publish: after every source object version is
    deleted, GetLayerVersion's Location still downloads the original archive, CodeSha256 unchanged.
    """
    lam = ctx.client("lambda")
    s3, bucket = _bucket(ctx, versioned=True)
    key = "layer.zip"
    archive = _zip({"python/survivor.py": "ALIVE = True\n"})
    s3.put_object(Bucket=bucket, Key=key, Body=archive)
    name = _layer_name(ctx)
    lam.publish_layer_version(LayerName=name, Content={"S3Bucket": bucket, "S3Key": key})

    versions = s3.list_object_versions(Bucket=bucket, Prefix=key).get("Versions") or []
    assert len(versions) == 1, f"one object version was written; S3 lists {len(versions)}"
    s3.delete_object(Bucket=bucket, Key=key, VersionId=versions[0]["VersionId"])
    left = s3.list_object_versions(Bucket=bucket, Prefix=key)
    remaining = (left.get("Versions") or []) + (left.get("DeleteMarkers") or [])
    assert remaining == [], (
        f"the source object must be gone, every version; S3 still lists {len(remaining)} entries"
    )

    got = lam.get_layer_version(LayerName=name, VersionNumber=1)
    body = _fetch(ctx, got["Content"]["Location"])
    assert _b64_sha256(body) == _b64_sha256(archive), (
        f"after the source object was deleted, the layer's Location must still download the "
        f"original {len(archive)}-byte archive; it downloaded {len(body)} bytes with digest "
        f"{_b64_sha256(body)!r}"
    )
    assert got["Content"]["CodeSha256"] == _b64_sha256(archive), (
        f"the layer's CodeSha256 must not change when its source is deleted; got "
        f"{got['Content']['CodeSha256']!r}"
    )


def _zip(files):
    """A deterministic-enough deflated zip of {name: text}, built in-process (no asset bucket)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _b64_sha256(data):
    """Lambda's CodeSha256 spelling: base64 of the raw SHA-256 digest, not hex."""
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run one teardown step; an already-gone target is fine, any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code == a or code.endswith(a) for a in _ABSENT_CODES):
            return
        teardown_code = exc.response.get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"{what}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _bucket(ctx, *, region=None, versioned=False):
    """Create a uniquely named bucket in *region* (default ctx.region), register its emptying delete."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name("sim2real-scn-lyr-")
    kwargs = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=name, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return s3, name


def _drop_bucket(s3, name):
    """Delete every object version and delete marker, then the bucket. Never raises."""
    def _do():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    _swallow(_do, f"bucket {name}")


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup; registered before the first
    publish and listing versions afresh at cleanup, so nothing published is left behind."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                _swallow(lambda v=lv["Version"]: lam.delete_layer_version(
                    LayerName=name, VersionNumber=v), f"layer {name}:{lv['Version']}")

    ctx.on_cleanup(lambda: _swallow(_drop, f"layer {name}"))
    return name


def _fetch(ctx, url):
    """GET a presigned URL the API returned and return the body bytes. The URL is never printed:
    it carries a session token in its query string."""
    _url, _route = ctx.endpoint_route(url)
    with urllib.request.urlopen(urllib.request.Request(_url, headers=_route), timeout=60) as resp:  # noqa: S310 - URL from the API's answer
        return resp.read()

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
