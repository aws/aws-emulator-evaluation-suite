"""create-dataset-reusing-name-on-same-flywheel-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-reusing-name-on-same-flywheel-rejected"
GROUP = "flywheel"
SERVICES = ["comprehend"]

# Twelve short reviews per sentiment label: comfortably above the 500-byte corpus minimum.
_CORPUS = "".join(
    f"{label},{phrase} (review number {i})\n"
    for label, phrase in (
        ("POSITIVE", "the blender works well and the lid seals tightly every time"),
        ("NEGATIVE", "the blender stopped working after a week and the lid leaks"),
    )
    for i in range(12)
)
_IN_USE = ("DATASET_IN_USE_MESSAGE: Dataset names must be unique within an AWS account, region and "
           "flywheel. A dataset with this name (<dataset-arn>) already exists for flywheel "
           "(<flywheel-name>).")


def _refusal(call) -> tuple[str, str]:
    """The ``(code, message)`` pair ``call`` is refused with; it raises if ``call`` succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _poll(ctx, read, stop, label: str):
    """Read until ``stop(value)`` holds, bounded by the time this check has left."""
    remaining = ctx.time_left()
    limit = max(30.0, remaining - 60.0) if remaining is not None else 900.0
    until = time.monotonic() + limit
    while True:
        value = read()
        if stop(value):
            return value
        if time.monotonic() >= until:
            raise AssertionError(f"gave up waiting for {label} after {limit:.0f}s: {value!r}")
        time.sleep(2)


def _ignore_missing(fn, *codes: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _status(cmp, flywheel: str) -> str:
    try:
        return cmp.describe_flywheel(FlywheelArn=flywheel)["FlywheelProperties"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return "ABSENT"


def _remove_flywheel(ctx, cmp, flywheel: str) -> None:
    """Delete once the flywheel is past CREATING; return only when it reads not found."""
    now = _poll(ctx, lambda: _status(cmp, flywheel), lambda s: s != "CREATING", "flywheel settled")
    if now not in ("ABSENT", "DELETING"):
        _ignore_missing(lambda: cmp.delete_flywheel(FlywheelArn=flywheel),
                        "ResourceNotFoundException")()
    _poll(ctx, lambda: _status(cmp, flywheel), lambda s: s == "ABSENT", "flywheel removal")


def _drop_bucket(s3, name: str) -> None:
    def go() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=item["Key"])
        s3.delete_bucket(Bucket=name)

    _ignore_missing(go, "NoSuchBucket")()


def _new_dataset(ctx, cmp, flywheel: str, name: str, bucket: str):
    return lambda: cmp.create_dataset(
        FlywheelArn=flywheel,
        DatasetName=name,
        DatasetType="TRAIN",
        InputDataConfig={"DataFormat": "COMPREHEND_CSV",
                         "DocumentClassifierInputDataConfig": {"S3Uri": f"s3://{bucket}/docs/"}},
        ClientRequestToken=ctx.unique_name("req-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


def _names_on(cmp, flywheel: str) -> list[str]:
    names, marker = [], {}
    while True:
        page = cmp.list_datasets(FlywheelArn=flywheel, **marker)
        names.extend(d["DatasetName"] for d in page["DatasetPropertiesList"])
        if not page.get("NextToken"):
            return sorted(names)
        marker = {"NextToken": page["NextToken"]}


def _finished(ctx, cmp, arn: str) -> dict:
    props = _poll(ctx, lambda: cmp.describe_dataset(DatasetArn=arn)["DatasetProperties"],
                  lambda p: p["Status"] != "CREATING", f"dataset {arn.rsplit('/', 1)[-1]}")
    assert props["Status"] == "COMPLETED", f"dataset ingestion ended {props['Status']!r}: {props!r}"
    return props


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateDataset reusing a dataset name on the same flywheel is refused and adds
    nothing, while a fresh name on that flywheel is accepted beside the first dataset.
    """
    cmp = ctx.client("comprehend")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-dsdup-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="docs/reviews.csv", Body=_CORPUS.encode("utf-8"))

    role = ctx.unique_name("sim2real-dsdup-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "comprehend.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="lake", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_ignore_missing(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="lake"), "NoSuchEntity"))

    flywheel_name = ctx.unique_name("sim2real-dsdup-")
    flywheel = None
    for attempt in range(10):
        try:
            flywheel = cmp.create_flywheel(
                FlywheelName=flywheel_name, DataAccessRoleArn=role_arn,
                DataLakeS3Uri=f"s3://{bucket}/datalake/", ModelType="DOCUMENT_CLASSIFIER",
                TaskConfig={"LanguageCode": "en", "DocumentClassificationConfig": {
                    "Mode": "MULTI_CLASS", "Labels": ["NEGATIVE", "POSITIVE"]}},
                ClientRequestToken=ctx.unique_name("req-"),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["FlywheelArn"]
            break
        except ClientError as exc:
            # IAM may not yet let Comprehend assume the role created a moment ago.
            msg = exc.response["Error"].get("Message", "").lower()
            if exc.response["Error"]["Code"] != "InvalidRequestException" or "role" not in msg \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda f=flywheel: _remove_flywheel(ctx, cmp, f))
    shape = (rf"^arn:aws(-[^:]+)?:comprehend:{re.escape(ctx.region)}:{ctx.account}"
             rf":flywheel/{re.escape(flywheel_name)}$")
    assert re.match(shape, flywheel), f"FlywheelArn {flywheel!r} does not match {shape!r}"
    _poll(ctx, lambda: _status(cmp, flywheel), lambda s: s == "ACTIVE", "flywheel ACTIVE")

    taken = ctx.unique_name("sim2real-train-")
    first = _new_dataset(ctx, cmp, flywheel, taken, bucket)()["DatasetArn"]
    assert first == f"{flywheel}/dataset/{taken}", f"first DatasetArn was {first!r}"
    _finished(ctx, cmp, first)

    code, message = _refusal(_new_dataset(ctx, cmp, flywheel, taken, bucket))
    # The message names the taken dataset's ARN and the flywheel; mask both to grade its template.
    masked = message.replace(first, "<dataset-arn>").replace(f"({flywheel_name})", "(<flywheel-name>)")
    got = (code, masked)
    assert got == ("ResourceInUseException", _IN_USE), (
        f"reusing the dataset name gave {got!r}, expected {('ResourceInUseException', _IN_USE)!r}")

    fresh = ctx.unique_name("sim2real-train-")
    second = _new_dataset(ctx, cmp, flywheel, fresh, bucket)()["DatasetArn"]
    _finished(ctx, cmp, second)
    names = _poll(ctx, lambda: _names_on(cmp, flywheel), lambda n: fresh in n, "fresh dataset listed")
    assert names == sorted([taken, fresh]), (
        f"ListDatasets on the flywheel gave {names!r}, expected the two distinct names only")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
