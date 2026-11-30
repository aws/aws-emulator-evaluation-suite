"""layer-content-does-not-echo-its-s3-source."""

from __future__ import annotations

import base64
import hashlib
import io
import sys
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-content-does-not-echo-its-s3-source"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]

_SOURCE_KEYS = ("S3Bucket", "S3Key", "S3ObjectVersion")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The same archive published inline and from S3 yields identical Content (only Location,
    CodeSha256, CodeSize; same digest and size), and neither echoes its S3 source location.
    """
    lam = ctx.client("lambda")
    archive = _zip({"python/same.py": "SAME = True\n"})
    s3, bucket = _bucket(ctx, versioned=True)
    s3.put_object(Bucket=bucket, Key="layer.zip", Body=archive)
    inline, from_s3 = _layer_name(ctx), _layer_name(ctx)
    lam.publish_layer_version(LayerName=inline, Content={"ZipFile": archive})
    lam.publish_layer_version(LayerName=from_s3, Content={"S3Bucket": bucket, "S3Key": "layer.zip"})

    a = lam.get_layer_version(LayerName=inline, VersionNumber=1)
    b = lam.get_layer_version(LayerName=from_s3, VersionNumber=1)
    for label, resp in (("inline", a), ("from-s3", b)):
        keys = sorted(resp["Content"])
        assert keys == ["CodeSha256", "CodeSize", "Location"], (
            f"the {label} layer's Content must carry exactly CodeSha256, CodeSize, Location; it "
            f"carries {keys!r}"
        )
        echoed = [k for k in _SOURCE_KEYS if k in resp or k in resp["Content"]]
        assert echoed == [], f"the {label} layer must not echo its source location; found {echoed!r}"
    pair_a = (a["Content"]["CodeSha256"], a["Content"]["CodeSize"])
    pair_b = (b["Content"]["CodeSha256"], b["Content"]["CodeSize"])
    assert pair_a == pair_b == (_b64_sha256(archive), len(archive)), (
        f"the same bytes must yield the same (CodeSha256, CodeSize) by either route; inline={pair_a!r}"
        f", from-s3={pair_b!r}, expected {(_b64_sha256(archive), len(archive))!r}"
    )
    top_a = sorted(k for k in a if k != "ResponseMetadata")
    top_b = sorted(k for k in b if k != "ResponseMetadata")
    assert top_a == top_b, f"the two routes must produce the same response keys; {top_a!r} vs {top_b!r}"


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

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
