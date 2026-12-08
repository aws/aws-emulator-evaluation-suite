"""flywheel-dataset-lists-describes-and-goes-with-its-flywheel."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flywheel-dataset-lists-describes-and-goes-with-its-flywheel"
GROUP = "flywheel"
SERVICES = ["comprehend"]

_TOPICS = {
    "BILLING": "my invoice for order {n} shows a charge that I do not recognise so please review the payment",
    "SHIPPING": "the parcel for order {n} has not arrived yet so please tell me where the courier is now",
}
# Ten comma-free documents per label: two CSV columns, well above the 500-byte minimum.
_ROWS = [(label, text.format(n=n)) for label, text in _TOPICS.items() for n in range(10)]
_LABELS = sorted(_TOPICS)
_FLYWHEEL_ARN = r"^arn:aws(-[^:]+)?:comprehend:{region}:{account}:flywheel/{name}$"


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait(ctx, read, done, what: str, floor_s: float = 30.0):
    """Poll ``read()`` until ``done(value)``, within the check's remaining time."""
    left = ctx.time_left()
    budget = max(floor_s, (left - 60.0) if left is not None else 900.0)
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _flywheel_status(cmp, arn: str) -> str:
    try:
        return cmp.describe_flywheel(FlywheelArn=arn)["FlywheelProperties"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_flywheel(ctx, cmp, arn: str) -> None:
    """Delete the flywheel once it leaves CREATING, then wait until it reads not found."""
    status = _wait(ctx, lambda: _flywheel_status(cmp, arn), lambda s: s != "CREATING",
                   "flywheel leaving CREATING")
    if status != "GONE" and status != "DELETING":
        try:
            cmp.delete_flywheel(FlywheelArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait(ctx, lambda: _flywheel_status(cmp, arn), lambda s: s == "GONE", "flywheel deleted")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-fwds-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-fwds-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="data-lake", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="data-lake"), "NoSuchEntity"))
    return arn


def _create_flywheel(ctx, cmp, name: str, role_arn: str, bucket: str) -> str:
    """CreateFlywheel for a new classifier, retrying while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return cmp.create_flywheel(
                FlywheelName=name,
                DataAccessRoleArn=role_arn,
                DataLakeS3Uri=f"s3://{bucket}/lake/",
                ModelType="DOCUMENT_CLASSIFIER",
                TaskConfig={"LanguageCode": "en", "DocumentClassificationConfig": {
                    "Mode": "MULTI_CLASS", "Labels": _LABELS}},
                ClientRequestToken=ctx.unique_name("t-"),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["FlywheelArn"]
        except ClientError as exc:
            # A just-created role reads as unassumable until IAM propagates it.
            err = exc.response["Error"]
            unassumable = "role" in err.get("Message", "").lower()
            if err["Code"] != "InvalidRequestException" or not unassumable or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _datasets(cmp, flywheel_arn: str) -> list[dict]:
    out, token = [], None
    while True:
        kw = {"FlywheelArn": flywheel_arn}
        if token:
            kw["NextToken"] = token
        page = cmp.list_datasets(**kw)
        out.extend(page["DatasetPropertiesList"])
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A dataset created on a flywheel with no trained model is listed and described by its ARN,
    holds the uploaded documents, and is removed together with its flywheel.
    """
    cmp = ctx.client("comprehend")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    body = "".join(f"{label},{text}\n" for label, text in _ROWS)
    s3.put_object(Bucket=bucket, Key="train/data.csv", Body=body.encode("utf-8"))
    role_arn = _make_role(ctx, iam, bucket)

    fw_name = ctx.unique_name("sim2real-fwds-")
    fw_arn = _create_flywheel(ctx, cmp, fw_name, role_arn, bucket)
    ctx.on_cleanup(lambda a=fw_arn: _delete_flywheel(ctx, cmp, a))
    pattern = _FLYWHEEL_ARN.format(region=re.escape(ctx.region), account=ctx.account, name=fw_name)
    assert re.match(pattern, fw_arn), f"FlywheelArn {fw_arn!r} does not match {pattern!r}"

    flywheel = _wait(ctx, lambda: cmp.describe_flywheel(FlywheelArn=fw_arn)["FlywheelProperties"],
                     lambda p: p["Status"] in ("ACTIVE", "FAILED"), "flywheel ACTIVE")
    assert flywheel["Status"] == "ACTIVE", f"flywheel ended {flywheel['Status']!r}: {flywheel!r}"
    assert "ActiveModelArn" not in flywheel, f"a new flywheel named a model: {flywheel!r}"

    ds_name = ctx.unique_name("sim2real-ds-")
    ds_arn = cmp.create_dataset(
        FlywheelArn=fw_arn,
        DatasetName=ds_name,
        DatasetType="TRAIN",
        InputDataConfig={"DataFormat": "COMPREHEND_CSV",
                         "DocumentClassifierInputDataConfig": {"S3Uri": f"s3://{bucket}/train/"}},
        ClientRequestToken=ctx.unique_name("t-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DatasetArn"]
    assert ds_arn == f"{fw_arn}/dataset/{ds_name}", (
        f"DatasetArn {ds_arn!r} is not the flywheel ARN plus /dataset/{ds_name}")

    props = _wait(ctx, lambda: cmp.describe_dataset(DatasetArn=ds_arn)["DatasetProperties"],
                  lambda p: p["Status"] in ("COMPLETED", "FAILED"), "dataset COMPLETED")
    assert props["Status"] == "COMPLETED", f"dataset ended {props['Status']!r}: {props!r}"
    seen = {k: props.get(k) for k in ("DatasetArn", "DatasetName", "DatasetType", "NumberOfDocuments")}
    want = {"DatasetArn": ds_arn, "DatasetName": ds_name, "DatasetType": "TRAIN",
            "NumberOfDocuments": len(_ROWS)}
    assert seen == want, f"DescribeDataset gave {seen!r}, expected {want!r}"

    listed = _wait(ctx, lambda: _datasets(cmp, fw_arn),
                   lambda ds: any(d["DatasetArn"] == ds_arn for d in ds), "dataset listed")
    assert [d["DatasetArn"] for d in listed] == [ds_arn], (
        f"ListDatasets on the flywheel gave {[d['DatasetArn'] for d in listed]!r}, expected only "
        f"the one dataset created on it")

    _delete_flywheel(ctx, cmp, fw_arn)
    got = _error(lambda: cmp.describe_dataset(DatasetArn=ds_arn))
    assert got == ("ResourceNotFoundException",
                   "RESOURCE_NOT_FOUND: Could not find specified resource."), (
        f"DescribeDataset after its flywheel was deleted gave {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
