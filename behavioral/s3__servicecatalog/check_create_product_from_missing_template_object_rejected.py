"""create-product-from-missing-template-object-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-product-from-missing-template-object-rejected"
GROUP = "template-storage"
SERVICES = ["s3", "servicecatalog"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]

_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"Label": {"Type": "String", "Default": "north"}},
    "Resources": {"Note": {"Type": "AWS::SSM::Parameter",
                           "Properties": {"Type": "String", "Value": {"Ref": "Label"}}}},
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


def _named(sc, name):
    """Ids of the products an administrator's search returns under exactly ``name``."""
    ids, token = [], None
    while True:
        kw = {"Filters": {"FullTextSearch": [name]}, "PageSize": 20}
        if token:
            kw["PageToken"] = token
        page = sc.search_products_as_admin(**kw)
        ids += [d["ProductViewSummary"]["ProductId"] for d in page.get("ProductViewDetails", [])
                if d["ProductViewSummary"]["Name"] == name]
        token = page.get("NextPageToken")
        if not token:
            return ids


@tags("axis:rejection", "plane:control", "cap:c3", "concern:negative-classes")
def run(ctx) -> None:
    """CreateProduct refuses a template URL whose S3 object does not exist and creates no product;
    once the object is written to that key, the identical request creates exactly one product.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_CreateProduct.html
    """
    s3, sc = ctx.client("s3"), ctx.client("servicecatalog")
    bucket = ctx.unique_name("sim2real-xsvc-scmiss-").lower()[:63]
    spec = {"Bucket": bucket}
    # A bucket outside us-east-1 names its Region.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def empty_and_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _MARK})

    key = "note.json"
    url = f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}"
    name = ctx.unique_name("sim2real-xsvc-sc-miss-")
    request = {"Name": name, "Owner": "sim2real", "Tags": _MARK,
               "ProductType": "CLOUD_FORMATION_TEMPLATE",
               "ProvisioningArtifactParameters": {"Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE",
                                                  "Info": {"LoadTemplateFromURL": url}}}

    try:
        stray = sc.create_product(IdempotencyToken=uuid.uuid4().hex, **request)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        pid = stray["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
        ctx.on_cleanup(_teardown(lambda p=pid: sc.delete_product(Id=p),
                                 "ResourceNotFoundException"))
        raise AssertionError("a product was created from a template object that does not exist")
    assert got == ("InvalidParametersException",
                   "Invalid templateBody. Please make sure that your template is valid"), (
        f"refusal of a missing template object: {got!r}")

    s3.put_object(Bucket=bucket, Key=key, Body=json.dumps(_TEMPLATE).encode())
    made = sc.create_product(IdempotencyToken=uuid.uuid4().hex, **request)
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda p=product: sc.delete_product(Id=p),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"prod-[a-z2-7]{13}", product), f"product id of length {len(product)}"

    left = ctx.time_left()
    budget = 120.0 if left is None else max(30.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:  # the search index catches up with a new product on its own clock
        found = _named(sc, name)
        if product in found or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert found == [product], (
        f"products named as the request: {len(found)} found, own product listed "
        f"{product in found!r}; want exactly the one created after the object was written")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
