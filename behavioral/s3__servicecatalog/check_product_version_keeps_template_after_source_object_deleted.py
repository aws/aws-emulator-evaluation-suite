"""product-version-keeps-template-after-source-object-deleted."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "product-version-keeps-template-after-source-object-deleted"
GROUP = "template-storage"
SERVICES = ["s3", "servicecatalog"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]

# Two parameters with distinct defaults and descriptions, so a parse of the template is visible.
_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {
        "Shade": {"Type": "String", "Default": "teal", "Description": "Colour of the marker."},
        "Weight": {"Type": "Number", "Default": "7", "Description": "Relative weight."},
    },
    "Resources": {"Marker": {"Type": "AWS::SSM::Parameter",
                             "Properties": {"Type": "String", "Value": {"Ref": "Shade"}}}},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _status(fn) -> int:
    """The HTTP status ``fn`` is refused with; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the read to be refused, but it returned {got!r}")


def _params(sc, product, version):
    """The version's parsed parameters as ``{key: (type, default, description)}``, read once the
    version is AVAILABLE."""
    deadline = time.monotonic() + 120
    while True:
        got = sc.describe_provisioning_artifact(
            ProductId=product, ProvisioningArtifactId=version,
            IncludeProvisioningArtifactParameters=True)
        if got.get("Status") == "AVAILABLE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the version is still {got.get('Status')!r} after 120 s")
        time.sleep(2)
    return {p["ParameterKey"]: (p.get("ParameterType"), p.get("DefaultValue"),
                                p.get("Description"))
            for p in got.get("ProvisioningArtifactParameters", [])}


@tags("axis:happy-path", "plane:control", "cap:c3", "concern:representation")
def run(ctx) -> None:
    """A product version keeps its own copy of the template it was created from: after the
    source object is deleted from S3, the version still reports the template's parameters,
    and a new version from the missing object is refused.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_DescribeProvisioningArtifact.html
    """
    s3, sc = ctx.client("s3"), ctx.client("servicecatalog")
    bucket = ctx.unique_name("sim2real-xsvc-sctpl-").lower()[:63]
    spec = {"Bucket": bucket}
    # A bucket outside us-east-1 names its Region.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def empty_and_delete():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _MARK})

    key = "marker.json"
    s3.put_object(Bucket=bucket, Key=key, Body=json.dumps(_TEMPLATE).encode())
    url = f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}"

    made = sc.create_product(
        Name=ctx.unique_name("sim2real-xsvc-sc-keep-"), Owner="sim2real", Tags=_MARK,
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}})
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda p=product: sc.delete_product(Id=p),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"prod-[a-z2-7]{13}", product), f"product id of length {len(product)}"
    version = made["ProvisioningArtifactDetail"]["Id"]
    assert re.fullmatch(r"pa-[a-z2-7]{13}", version), f"version id of length {len(version)}"

    want = {"Shade": ("String", "teal", "Colour of the marker."),
            "Weight": ("Number", "7", "Relative weight.")}
    before = _params(sc, product, version)
    assert before == want, f"parameters parsed from the template: {before!r}, want {want!r}"

    s3.delete_object(Bucket=bucket, Key=key)
    deadline = time.monotonic() + 60
    while True:  # the delete is visible to every S3 reader once a HEAD answers 404
        status = _status(lambda: s3.head_object(Bucket=bucket, Key=key))
        if status == 404 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == 404, f"HEAD of the deleted template object answered {status!r}, want 404"

    after = _params(sc, product, version)
    assert after == want, (
        f"after the source object was deleted the version reports {after!r}, want {want!r}")

    try:
        extra = sc.create_provisioning_artifact(
            ProductId=product, IdempotencyToken=uuid.uuid4().hex,
            Parameters={"Name": "v2", "Type": "CLOUD_FORMATION_TEMPLATE",
                        "Info": {"LoadTemplateFromURL": url}})
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        made_v2 = extra["ProvisioningArtifactDetail"]["Id"]
        ctx.on_cleanup(_teardown(lambda p=product, v=made_v2: sc.delete_provisioning_artifact(
            ProductId=p, ProvisioningArtifactId=v), "ResourceNotFoundException"))
        raise AssertionError("a version from the deleted object was accepted")
    assert got == ("InvalidParametersException",
                   "Invalid templateBody. Please make sure that your template is valid"), (
        f"refusal of a version from the deleted object: {got!r}")

    listed = sc.list_provisioning_artifacts(ProductId=product)["ProvisioningArtifactDetails"]
    names = sorted(a["Name"] for a in listed)
    assert names == ["v1"], f"versions after the refused create: {names!r}, want ['v1']"

    stored = sc.describe_provisioning_artifact(
        ProductId=product, ProvisioningArtifactId=version, Verbose=True)["Info"]
    body = stored.get("CloudFormationTemplate")
    assert isinstance(body, str) and json.loads(body) == _TEMPLATE, (
        f"v1's stored template after the source was deleted: {body!r}")

    # A different template under the same key: the new version reads it, the old one keeps its own.
    second = json.loads(json.dumps(_TEMPLATE))
    second["Parameters"]["Shade"]["Default"] = "amber"
    s3.put_object(Bucket=bucket, Key=key, Body=json.dumps(second).encode())
    v2 = sc.create_provisioning_artifact(
        ProductId=product, IdempotencyToken=uuid.uuid4().hex,
        Parameters={"Name": "v2", "Type": "CLOUD_FORMATION_TEMPLATE",
                    "Info": {"LoadTemplateFromURL": url}})["ProvisioningArtifactDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=product, v=v2: sc.delete_provisioning_artifact(
        ProductId=p, ProvisioningArtifactId=v), "ResourceNotFoundException"))
    assert re.fullmatch(r"pa-[a-z2-7]{13}", v2), f"second version id of length {len(v2)}"
    want_v2 = dict(want, Shade=("String", "amber", "Colour of the marker."))
    got_v2 = _params(sc, product, v2)
    assert got_v2 == want_v2, f"v2 parameters: {got_v2!r}, want {want_v2!r}"
    kept = _params(sc, product, version)
    assert kept == want, f"v1 parameters after v2 was created: {kept!r}, want {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
