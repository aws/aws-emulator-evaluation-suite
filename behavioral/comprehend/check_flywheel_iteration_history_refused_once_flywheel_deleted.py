"""flywheel-iteration-history-refused-once-flywheel-deleted."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flywheel-iteration-history-refused-once-flywheel-deleted"
GROUP = "flywheels"
SERVICES = ["comprehend"]

_NOT_FOUND = ("ResourceNotFoundException", "RESOURCE_NOT_FOUND: Could not find specified resource.")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, floor_s: float, reserve_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return 900.0
    return max(floor_s, left - reserve_s)


def _flywheel_status(cmp, arn: str) -> str | None:
    """The flywheel's Status, or None once DescribeFlywheel answers not-found."""
    try:
        return cmp.describe_flywheel(FlywheelArn=arn)["FlywheelProperties"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _poll_status(cmp, arn: str, done, budget_s: float, what: str) -> str | None:
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        status = _flywheel_status(cmp, arn)
        if done(status):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"flywheel did not {what} within {budget_s:.0f}s; status {status!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _history(cmp, arn: str) -> list:
    rows, token = [], None
    for _ in range(20):
        kwargs = {"FlywheelArn": arn}
        if token:
            kwargs["NextToken"] = token
        page = cmp.list_flywheel_iteration_history(**kwargs)
        rows.extend(page["FlywheelIterationPropertiesList"])
        token = page.get("NextToken")
        if not token:
            return rows
    raise AssertionError("iteration history kept returning a NextToken after 20 pages")


def _delete_flywheel(cmp, arn: str, budget_s: float) -> None:
    """Delete once the flywheel has left CREATING/UPDATING, then wait until it reads not-found."""
    status = _poll_status(cmp, arn, lambda s: s not in ("CREATING", "UPDATING"), budget_s, "settle")
    if status is None:
        return
    if status != "DELETING":
        try:
            cmp.delete_flywheel(FlywheelArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll_status(cmp, arn, lambda s: s is None, budget_s, "disappear")


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A flywheel created for a new model lists an empty iteration history while it lives; once
    deleted, its iteration history, a describe and a second delete are each refused as not found.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/flywheels-about.html
    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_ListFlywheelIterationHistory.html
    """
    cmp = ctx.client("comprehend")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-fwlake-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    role_name = ctx.unique_name("sim2real-fwrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    lake_access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="lake", PolicyDocument=json.dumps(lake_access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="lake"), "NoSuchEntity"
    ))

    name = ctx.unique_name("sim2real-fw-")
    request = {
        "FlywheelName": name,
        "DataAccessRoleArn": role_arn,
        "ModelType": "ENTITY_RECOGNIZER",
        "TaskConfig": {
            "LanguageCode": "en",
            "EntityRecognitionConfig": {"EntityTypes": [{"Type": "GADGET"}]},
        },
        "DataLakeS3Uri": f"s3://{bucket}/lake/",
        "ClientRequestToken": str(uuid.uuid4()),
        "Tags": tag,
    }
    expected_arn = f"arn:aws:comprehend:{ctx.region}:{ctx.account}:flywheel/{name}"
    created = None
    delay = 2.0
    for attempt in range(8):
        try:
            created = cmp.create_flywheel(**request)
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by the service.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    arn = created["FlywheelArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: _delete_flywheel(cmp, a, 120.0), "ResourceNotFoundException"),
        holds_earlier=True,
    )
    assert arn == expected_arn, f"CreateFlywheel returned an ARN of shape {arn!r}, expected {expected_arn!r}"

    status = _poll_status(
        cmp, arn, lambda s: s in ("ACTIVE", "FAILED"), _wait_budget(ctx, 60.0, 150.0), "become ACTIVE"
    )
    props = cmp.describe_flywheel(FlywheelArn=arn)["FlywheelProperties"]
    assert status == "ACTIVE", f"flywheel ended {status!r}: {props.get('Message')!r}"
    assert "ActiveModelArn" not in props, f"a flywheel for a new model reported {props['ActiveModelArn']!r}"

    live = _history(cmp, arn)
    assert live == [], f"a flywheel that never ran an iteration listed {len(live)} iteration(s): {live!r}"

    cmp.delete_flywheel(FlywheelArn=arn)
    _poll_status(cmp, arn, lambda s: s is None, _wait_budget(ctx, 60.0, 90.0), "disappear after delete")

    got = _refusal(lambda: cmp.list_flywheel_iteration_history(FlywheelArn=arn))
    assert got == _NOT_FOUND, f"iteration history of the deleted flywheel answered {got!r}, expected {_NOT_FOUND!r}"

    got = _refusal(lambda: cmp.describe_flywheel(FlywheelArn=arn))
    assert got == _NOT_FOUND, f"DescribeFlywheel of the deleted flywheel answered {got!r}, expected {_NOT_FOUND!r}"

    got = _refusal(lambda: cmp.delete_flywheel(FlywheelArn=arn))
    assert got == _NOT_FOUND, f"deleting the flywheel a second time answered {got!r}, expected {_NOT_FOUND!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
