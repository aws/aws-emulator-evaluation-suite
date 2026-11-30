"""layer-publish-rejected-for-an-unknown-s3-object-version."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-publish-rejected-for-an-unknown-s3-object-version"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]

_NO_SUCH_VERSION_MSG = (
    "Error occurred while GetObjectVersion. S3 Error Code: NoSuchVersion. "
    "S3 Error Message: The specified version does not exist."
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An S3ObjectVersion the object does not have is refused with InvalidParameterValueException,
    even though the bucket and key both exist and an unpinned publish of them succeeds — the
    version id is part of the reference, not a hint.
    """
    lam = ctx.client("lambda")
    s3, bucket = _bucket(ctx, versioned=True)
    real = s3.put_object(Bucket=bucket, Key="layer.zip",
                         Body=_zip({"python/p.py": "P = 1\n"}))["VersionId"]
    # A second, syntactically valid version id that is permanently deleted, so it is unknown to
    # S3 rather than merely malformed.
    gone = s3.put_object(Bucket=bucket, Key="layer.zip",
                         Body=_zip({"python/p.py": "P = 2\n"}))["VersionId"]
    s3.delete_object(Bucket=bucket, Key="layer.zip", VersionId=gone)
    good = {"S3Bucket": bucket, "S3Key": "layer.zip", "S3ObjectVersion": real}
    bad = {"S3Bucket": bucket, "S3Key": "layer.zip", "S3ObjectVersion": gone}
    name = _layer_name(ctx)

    # Positive control: the same layer publishes from a valid S3 source.
    ok = lam.publish_layer_version(LayerName=name, Content=good)
    assert ok["Version"] == 1, f"the control publish must create version 1; got {ok['Version']!r}"

    got = _err(lambda: lam.publish_layer_version(LayerName=name, Content=bad))
    assert got == ("InvalidParameterValueException", _NO_SUCH_VERSION_MSG), (
        f"a publish pinned to an object version that does not exist must be refused with "
        f"InvalidParameterValueException {_NO_SUCH_VERSION_MSG!r}; got {got!r}"
    )
    after = _versions(lam, name)
    assert after == [1], (
        f"the refused publish must not create a version; ListLayerVersions reports {after!r}"
    )


def _zip(files):
    """A deterministic-enough deflated zip of {name: text}, built in-process (no asset bucket)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _err(fn):
    """The AWS ``(code, message)`` fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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


def _versions(lam, name, **kwargs):
    """Every version number ListLayerVersions reports for *name*, in the order it reports them."""
    out = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name, **kwargs):
        out += [lv["Version"] for lv in page.get("LayerVersions") or []]
    return out

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
