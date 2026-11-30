"""layer-publish-rejected-for-a-bucket-in-another-region."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-publish-rejected-for-a-bucket-in-another-region"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]

def _region_msg(region):
    """Lambda's wrapped S3 PermanentRedirect message naming the bucket's own *region*."""
    return (
        "Error occurred while GetObject. S3 Error Code: PermanentRedirect. S3 Error Message: "
        f"The bucket is in this region: {region}. Please use this region to retry the request"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A layer's S3 source must live in the layer's own region: the same archive in a bucket of
    another region is refused with InvalidParameterValueException and mints no version.
    """
    lam = ctx.client("lambda")
    archive = _zip({"python/p.py": "P = 1\n"})
    s3, bucket = _bucket(ctx)
    s3.put_object(Bucket=bucket, Key="layer.zip", Body=archive)
    foreign_region = _other_region(ctx)
    s3o, foreign = _bucket(ctx, region=foreign_region)
    s3o.put_object(Bucket=foreign, Key="layer.zip", Body=archive)
    good = {"S3Bucket": bucket, "S3Key": "layer.zip"}
    bad = {"S3Bucket": foreign, "S3Key": "layer.zip"}
    name = _layer_name(ctx)

    # Positive control: the same layer publishes from a valid S3 source.
    ok = lam.publish_layer_version(LayerName=name, Content=good)
    assert ok["Version"] == 1, f"the control publish must create version 1; got {ok['Version']!r}"

    want_msg = _region_msg(foreign_region)
    got = _err(lambda: lam.publish_layer_version(LayerName=name, Content=bad))
    assert got == ("InvalidParameterValueException", want_msg), (
        f"a publish from a bucket in another region must be refused with InvalidParameterValueException "
        f"{want_msg!r}; got {got!r}"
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


def _other_region(ctx):
    """A second commercial region, never the one the check runs in."""
    return "us-east-2" if ctx.region != "us-east-2" else "us-west-2"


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
