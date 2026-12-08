"""create-flywheel-reusing-live-name-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flywheel-reusing-live-name-rejected"
GROUP = "flywheel"
SERVICES = ["comprehend"]

_ACTIVE_BUDGET_S = 900
_GONE_BUDGET_S = 600
_IN_USE_TEMPLATE = (
    "FLYWHEEL_IN_USE_MESSAGE: Flywheel names must be unique within an AWS account and region."
    " A flywheel with this name already exists (<arn>)."
)
_ARN = re.compile(r"arn:aws[-a-z]*:comprehend:[^)\s]+")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _wait_budget(ctx, cap_s: float) -> float:
    """Seconds a wait may take: its cap, held under the check's remaining time with a floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 60.0))


def _own_bucket(ctx, s3, tag_value: str) -> str:
    bucket = ctx.unique_name("sim2real-fwlake-")
    if ctx.region == "us-east-1":  # us-east-1 takes no LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )

    def empty_and_delete(b=bucket):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=b):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=b, Delete={"Objects": keys, "Quiet": True})
            s3.delete_bucket(Bucket=b)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(empty_and_delete)
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": tag_value}]}
    )
    return bucket


def _lake_role(ctx, iam, bucket: str, tag_value: str) -> str:
    """A role Comprehend assumes, allowed to read, write and list only the check's own bucket."""
    name = ctx.unique_name("sim2real-fwrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": tag_value}],
    )["Role"]["Arn"]

    def drop(n=name):
        try:
            iam.delete_role_policy(RoleName=n, PolicyName="lake")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=n)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="lake", PolicyDocument=json.dumps(policy))
    return arn


def _delete_flywheel_until_gone(cm, arn: str, budget_s: float) -> None:
    """Delete the flywheel (waiting out a busy state) and poll until it reads not found."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            cm.delete_flywheel(FlywheelArn=arn)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    while True:
        try:
            status = cm.describe_flywheel(FlywheelArn=arn)["FlywheelProperties"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"flywheel still reads Status {status!r} after {budget_s:.0f}s")
        time.sleep(2.0)


def _create_flywheel(ctx, cm, name: str, role_arn: str, lake_uri: str, tag_value: str) -> str:
    """CreateFlywheel for a new classifier, retrying only while the new role propagates."""
    for attempt in range(8):
        try:
            arn = cm.create_flywheel(
                FlywheelName=name, DataAccessRoleArn=role_arn, DataLakeS3Uri=lake_uri,
                ModelType="DOCUMENT_CLASSIFIER",
                TaskConfig={
                    "LanguageCode": "en",
                    "DocumentClassificationConfig": {
                        "Mode": "MULTI_CLASS", "Labels": ["billing", "shipping"],
                    },
                },
                ClientRequestToken=str(uuid.uuid4()),
                Tags=[{"Key": "sim2real", "Value": tag_value}],
            )["FlywheelArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))
            continue
        ctx.on_cleanup(lambda a=arn: _delete_flywheel_until_gone(cm, a, _wait_budget(ctx, _GONE_BUDGET_S)))
        return arn
    raise AssertionError("CreateFlywheel was never accepted")


def _wait_active(ctx, cm, arn: str) -> dict:
    budget = _wait_budget(ctx, _ACTIVE_BUDGET_S)
    deadline = time.monotonic() + budget
    while True:
        props = cm.describe_flywheel(FlywheelArn=arn)["FlywheelProperties"]
        if props["Status"] == "ACTIVE":
            return props
        if props["Status"] == "FAILED":
            raise AssertionError(f"flywheel reached FAILED: {props.get('Message')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"flywheel Status {props['Status']!r} after {budget:.0f}s")
        time.sleep(2.0)


def _flywheel_arns(cm) -> list[str]:
    """Every FlywheelArn ListFlywheels returns, following NextToken."""
    arns, kwargs = [], {}
    for _ in range(50):
        page = cm.list_flywheels(**kwargs)
        arns += [f["FlywheelArn"] for f in page["FlywheelSummaryList"]]
        if not page.get("NextToken"):
            return arns
        kwargs = {"NextToken": page["NextToken"]}
    raise AssertionError("ListFlywheels kept returning NextToken after 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFlywheel reusing the name of a live flywheel is refused and leaves the first one's
    data lake as DescribeFlywheel reports it, while a fresh name with the same input is accepted.
    """
    cm = ctx.client("comprehend")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag_value = CHECK
    bucket = _own_bucket(ctx, s3, tag_value)
    role_arn = _lake_role(ctx, iam, bucket, tag_value)
    name = ctx.unique_name("sim2real-fw-")
    arn = _create_flywheel(ctx, cm, name, role_arn, f"s3://{bucket}/first", tag_value)
    assert arn.endswith(f":flywheel/{name}") and arn.split(":")[3:5] == [ctx.region, ctx.account], (
        f"CreateFlywheel returned an ARN not naming flywheel {name!r} in this account and Region: {arn!r}"
    )
    first = _wait_active(ctx, cm, arn)
    assert first["DataLakeS3Uri"].startswith(f"s3://{bucket}/first/"), (
        f"DataLakeS3Uri {first['DataLakeS3Uri']!r} is not under s3://{bucket}/first/"
    )
    assert first["ModelType"] == "DOCUMENT_CLASSIFIER", f"ModelType {first['ModelType']!r}"
    labels = first["TaskConfig"]["DocumentClassificationConfig"]["Labels"]
    assert sorted(labels) == ["billing", "shipping"], f"TaskConfig labels read back as {labels!r}"

    got = _refusal(lambda: cm.create_flywheel(
        FlywheelName=name, DataAccessRoleArn=role_arn, DataLakeS3Uri=f"s3://{bucket}/second",
        ModelType="DOCUMENT_CLASSIFIER",
        TaskConfig={"LanguageCode": "en", "DocumentClassificationConfig": {
            "Mode": "MULTI_CLASS", "Labels": ["billing", "shipping"]}},
        ClientRequestToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": tag_value}],
    ))
    code, message = got
    assert code == "ResourceInUseException", f"CreateFlywheel reusing a live name: code {code!r}"
    masked = _ARN.sub("<arn>", message)
    assert masked == _IN_USE_TEMPLATE, (
        f"CreateFlywheel reusing a live name: message {masked!r}, expected {_IN_USE_TEMPLATE!r}"
    )
    assert _ARN.findall(message) == [arn], f"the refusal names {_ARN.findall(message)!r}, not {arn!r}"

    still = cm.describe_flywheel(FlywheelArn=arn)["FlywheelProperties"]
    assert still["DataLakeS3Uri"] == first["DataLakeS3Uri"], (
        f"the refused create moved the data lake to {still['DataLakeS3Uri']!r}"
    )
    listed = _flywheel_arns(cm)
    assert listed.count(arn) == 1, f"ListFlywheels names the flywheel {listed.count(arn)} times"

    other = ctx.unique_name("sim2real-fw-")
    other_arn = _create_flywheel(ctx, cm, other, role_arn, f"s3://{bucket}/second", tag_value)
    assert other_arn.endswith(f":flywheel/{other}"), f"the fresh name got ARN {other_arn!r}"
    second = _wait_active(ctx, cm, other_arn)
    assert second["DataLakeS3Uri"].startswith(f"s3://{bucket}/second/"), (
        f"the fresh flywheel's DataLakeS3Uri is {second['DataLakeS3Uri']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
