"""layer-s3-object-version-pins-the-older-bytes."""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-s3-object-version-pins-the-older-bytes"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With `S3ObjectVersion` set, PublishLayerVersion must read THAT version of the object, not
    the current one: a publish pinned to the first of two versions carries the first's digest, and
    an unpinned publish of the same key carries the current (second) version's digest.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_PublishLayerVersion.html
    """
    lam = ctx.client("lambda")
    s3, bucket = _bucket(ctx, versioned=True)
    key = "layer.zip"
    first = _zip({"python/marker.py": "GENERATION = 'first'\n"})
    second = _zip({"python/marker.py": "GENERATION = 'second-and-longer'\n"})
    v1 = s3.put_object(Bucket=bucket, Key=key, Body=first)["VersionId"]
    v2 = s3.put_object(Bucket=bucket, Key=key, Body=second)["VersionId"]
    assert v1 != v2, f"a versioned bucket must mint a new VersionId per put; got {v1!r} twice"
    name = _layer_name(ctx)

    pinned = lam.publish_layer_version(
        LayerName=name, Content={"S3Bucket": bucket, "S3Key": key, "S3ObjectVersion": v1})
    assert pinned["Content"]["CodeSha256"] == _b64_sha256(first), (
        f"a publish pinned to the FIRST object version must carry its digest "
        f"{_b64_sha256(first)!r}; it carries {pinned['Content']['CodeSha256']!r} (the current "
        f"version's digest is {_b64_sha256(second)!r})"
    )
    assert pinned["Content"]["CodeSize"] == len(first), (
        f"pinned CodeSize must be {len(first)}; got {pinned['Content']['CodeSize']!r}"
    )

    current = lam.publish_layer_version(LayerName=name, Content={"S3Bucket": bucket, "S3Key": key})
    assert current["Content"]["CodeSha256"] == _b64_sha256(second), (
        f"an unpinned publish must read the CURRENT object version, digest {_b64_sha256(second)!r}; "
        f"it carries {current['Content']['CodeSha256']!r}"
    )
    assert (pinned["Version"], current["Version"]) == (1, 2), (
        f"the two publishes must be versions (1, 2); got {(pinned['Version'], current['Version'])!r}"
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


def _swallow(fn):
    """Run one teardown step; a failed delete raises, except on the resource's own not-found code."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code == a or code.endswith(a) for a in _ABSENT_CODES):
            return
        raise


def _bucket(ctx, *, region=None, versioned=False):
    """Create a uniquely named bucket in *region* (default ctx.region), register its emptying delete."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name("sim2real-scn-lyr-")
    # us-east-1 is the one region CreateBucket refuses a LocationConstraint for.
    kwargs = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=name, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return s3, name


def _drop_bucket(s3, name):
    """Delete every object version and delete marker, then the bucket."""
    def _do():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    _swallow(_do)


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup.

    Registered before the first publish, so a publish that succeeds and a later assertion that fails
    still leave nothing behind. Lists versions afresh at cleanup time: the check may have published
    or deleted versions since.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                _swallow(lambda v=lv["Version"]: lam.delete_layer_version(
                    LayerName=name, VersionNumber=v))

    ctx.on_cleanup(lambda: _swallow(_drop))
    return name

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
