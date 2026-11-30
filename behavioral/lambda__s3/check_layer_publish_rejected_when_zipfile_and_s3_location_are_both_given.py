"""layer-publish-rejected-when-zipfile-and-s3-location-are-both-given."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-publish-rejected-when-zipfile-and-s3-location-are-both-given"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Content takes EITHER an inline ZipFile OR an S3 location; supplying both is refused with
    InvalidParameterValueException rather than one silently winning, so a layer's origin never
    depends on an implementation's precedence rule.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_PublishLayerVersion.html
    """
    lam = ctx.client("lambda")
    archive = _zip({"python/p.py": "P = 1\n"})
    s3, bucket = _bucket(ctx)
    s3.put_object(Bucket=bucket, Key="layer.zip", Body=archive)
    good = {"S3Bucket": bucket, "S3Key": "layer.zip"}
    bad = {"ZipFile": archive, "S3Bucket": bucket, "S3Key": "layer.zip"}
    name = _layer_name(ctx)

    # Positive control: the same layer publishes from a valid S3 source.
    ok = lam.publish_layer_version(LayerName=name, Content=good)
    assert ok["Version"] == 1, f"the control publish must create version 1; got {ok['Version']!r}"

    error = _error(lambda: lam.publish_layer_version(LayerName=name, Content=bad))
    assert error["Code"] == "InvalidParameterValueException", (
        f"a publish carrying both ZipFile and an S3 location must be refused with InvalidParameterValueException; got {error['Code']!r}"
    )
    expected_message = "Please do not provide other FunctionCode parameters when providing a ZipFile."
    assert error["Message"] == expected_message, (
        f"expected the message {expected_message!r}, got {error['Message']!r}"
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


def _error(fn):
    """The AWS error (Code, Message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bucket(ctx, *, region=None, versioned=False):
    """Create a uniquely named bucket in *region* (default ctx.region), register its emptying delete."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name("sim2real-scn-lyr-")
    # us-east-1 is the only region PutBucketLocationConstraint takes none for; every other region
    # requires it.
    kwargs = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=name, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return s3, name


def _drop_bucket(s3, name):
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
    def _do():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    _teardown(_do, "NoSuchBucket")()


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
                _teardown(lambda v=lv["Version"]: lam.delete_layer_version(
                    LayerName=name, VersionNumber=v), "ResourceNotFoundException")()

    ctx.on_cleanup(_drop)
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
