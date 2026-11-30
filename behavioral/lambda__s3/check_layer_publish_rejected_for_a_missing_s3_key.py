"""layer-publish-rejected-for-a-missing-s3-key."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-publish-rejected-for-a-missing-s3-key"
GROUP = "layer-content-from-s3"
SERVICES = ["lambda", "s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion reads the S3 object synchronously: a key absent from an existing bucket
    is refused at publish time with InvalidParameterValueException naming S3's NoSuchKey, and no
    version is created. The same layer still publishes from a valid S3 source.

    Reference: https://docs.aws.amazon.com/lambda/latest/API_PublishLayerVersion.html
    """
    lam = ctx.client("lambda")
    s3, bucket = _bucket(ctx)
    s3.put_object(Bucket=bucket, Key="present.zip", Body=_zip({"python/p.py": "P = 1\n"}))
    good = {"S3Bucket": bucket, "S3Key": "present.zip"}
    bad = {"S3Bucket": bucket, "S3Key": "absent.zip"}
    name = _layer_name(ctx)

    # Positive control: the same layer publishes from a valid S3 source.
    ok = lam.publish_layer_version(LayerName=name, Content=good)
    assert ok["Version"] == 1, f"the control publish must create version 1; got {ok['Version']!r}"

    code, message = _error(lambda: lam.publish_layer_version(LayerName=name, Content=bad))
    assert code == "InvalidParameterValueException", (
        f"a publish naming a key that does not exist in an existing bucket must be refused with InvalidParameterValueException; got {code!r}"
    )
    assert message == (
        "Error occurred while GetObject. S3 Error Code: NoSuchKey. S3 Error Message: "
        "The specified key does not exist."
    ), message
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
    """(code, message) of the ClientError ``fn`` raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _teardown(undo, *not_found: str):
    """Run cleanup via ``undo()``; a failed delete raises unless its code is in ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bucket(ctx, *, region=None, versioned=False):
    """Create a uniquely named, tagged bucket in *region* (default ctx.region), register its emptying delete."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name("sim2real-scn-lyr-")
    kwargs = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=name, **kwargs)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return s3, name


def _drop_bucket(s3, name):
    """Delete every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=name, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=name)


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup.

    Registered before the first publish, so a publish that succeeds and a later assertion that fails
    still leave nothing behind. Lists versions afresh at cleanup time: the check may have published
    or deleted versions since.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")

    def _drop():
        failures = []
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                v = lv["Version"]
                try:
                    lam.delete_layer_version(LayerName=name, VersionNumber=v)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        failures.append((v, exc))
        if failures:
            raise AssertionError(f"failed to delete layer {name} version(s): {failures!r}")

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
