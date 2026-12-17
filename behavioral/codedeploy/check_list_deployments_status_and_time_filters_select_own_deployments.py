"""list-deployments-status-and-time-filters-select-own-deployments."""
from __future__ import annotations

import datetime
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployments-status-and-time-filters-select-own-deployments"
GROUP = "query"
SERVICES = ["codedeploy"]

_TERMINAL = ("Succeeded", "Failed", "Stopped")
_LABEL = [{"Key": "sim2real", "Value": "list-deployments-filters"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _service_role(ctx, iam) -> str:
    """A CodeDeploy service role allowed only the instance lookups an EC2 tag group needs."""
    name = ctx.unique_name("sim2real-cdfilter-svc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "codedeploy.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    lookups = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeInstances",
                    "ec2:DescribeInstanceStatus",
                    "tag:GetResources",
                    "autoscaling:DescribeAutoScalingGroups",
                ],
                "Resource": "*",
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="lookups", PolicyDocument=json.dumps(lookups))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="lookups"), "NoSuchEntity"
        )
    )
    return arn


def _bundle(ctx, s3) -> dict:
    """An S3 revision in a bucket this check owns."""
    bucket = ctx.unique_name("sim2real-cdfilter-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("appspec.yml", "version: 0.0\nos: linux\n")
    s3.put_object(Bucket=bucket, Key="rev.zip", Body=raw.getvalue())
    ctx.on_cleanup(
        _teardown(
            lambda: s3.delete_object(Bucket=bucket, Key="rev.zip"), "NoSuchBucket", "NoSuchKey"
        )
    )
    return {"revisionType": "S3", "s3Location": {"bucket": bucket, "key": "rev.zip", "bundleType": "zip"}}


def _empty_group(ctx, cd, app: str, role_arn: str) -> str:
    """A Server deployment group whose EC2 tag filter selects no instance."""
    name = ctx.unique_name("sim2real-cdfilter-dg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app,
                deploymentGroupName=name,
                serviceRoleArn=role_arn,
                ec2TagFilters=[{"Key": "sim2real-none", "Value": name, "Type": "KEY_AND_VALUE"}],
            )
            break
        except ClientError as exc:
            # CodeDeploy refuses a fresh role until it can assume it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    ctx.on_cleanup(
        _teardown(
            lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=name),
            "ApplicationDoesNotExistException",
        )
    )
    return name


def _finished(cd, deployment_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    info = cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]
    while info["status"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment never reached a terminal status; last {info['status']!r}")
        time.sleep(2.0)
        info = cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]
    return info


def _listed(cd, app: str, group: str, **filters) -> list:
    pages = cd.get_paginator("list_deployments").paginate(
        applicationName=app, deploymentGroupName=group, **filters
    )
    return [d for page in pages for d in page["deployments"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDeployments for one group returns only that group's deployments, and includeOnlyStatuses
    and createTimeRange keep or drop each one by its actual final status and creation time.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_ListDeployments.html
    """
    cd = ctx.client("codedeploy")
    role_arn = _service_role(ctx, ctx.client("iam"))
    revision = _bundle(ctx, ctx.client("s3"))

    app = ctx.unique_name("sim2real-cdfilter-app-")
    cd.create_application(applicationName=app, computePlatform="Server", tags=_LABEL)
    ctx.on_cleanup(
        _teardown(
            lambda: cd.delete_application(applicationName=app),
            "ApplicationDoesNotExistException",
        )
    )
    first = _empty_group(ctx, cd, app, role_arn)
    second = _empty_group(ctx, cd, app, role_arn)

    clock_before = datetime.datetime.now(datetime.timezone.utc)
    mine_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=first, revision=revision
    )["deploymentId"]
    clock_after = datetime.datetime.now(datetime.timezone.utc)
    other_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=second, revision=revision
    )["deploymentId"]
    for label, value in (("first", mine_id), ("second", other_id)):
        assert re.fullmatch(r"d-[A-Z0-9]{9}", value), (
            f"the {label} group's deployment id has an unexpected shape: {value!r}"
        )
    assert mine_id != other_id, "two deployments to different groups were given the same id"
    left = ctx.time_left()
    budget_s = 120.0 if left is None else max(10.0, min(120.0, left / 3))
    info = _finished(cd, mine_id, budget_s)
    _finished(cd, other_id, budget_s)
    # A group whose filter selects no instance cannot succeed.
    assert info["status"] == "Failed", f"a deployment to an empty group ended {info['status']!r}"

    unfiltered = _listed(cd, app, first)
    assert unfiltered == [mine_id], (
        f"the first group listed {len(unfiltered)} id(s), expected only its own deployment "
        f"(the sibling group's deployment listed: {other_id in unfiltered})"
    )

    by_status = _listed(cd, app, first, includeOnlyStatuses=["Failed"])
    assert by_status == [mine_id], (
        f"includeOnlyStatuses=[Failed] listed {len(by_status)} id(s), expected the failed deployment"
    )
    other_statuses = ["Created", "Queued", "InProgress", "Baking", "Succeeded", "Stopped", "Ready"]
    excluded = _listed(cd, app, first, includeOnlyStatuses=other_statuses)
    assert excluded == [], (
        f"filtering on every status but Failed still listed {len(excluded)} id(s)"
    )

    # The creation time is the caller's wall clock at the request, within a generous skew.
    created = info["createTime"]
    skew = datetime.timedelta(minutes=5)
    assert clock_before - skew <= created <= clock_after + skew, (
        f"createTime {created.isoformat()} lies outside the request window "
        f"{clock_before.isoformat()}..{clock_after.isoformat()} by more than {skew}"
    )
    hour = datetime.timedelta(hours=1)
    around = {"start": clock_before - hour, "end": clock_after + hour}
    spanning = _listed(cd, app, first, createTimeRange=around)
    assert spanning == [mine_id], (
        f"a window an hour either side of the request listed {len(spanning)} id(s), expected one"
    )
    before = _listed(
        cd, app, first,
        createTimeRange={"start": clock_before - 2 * hour, "end": clock_before - hour},
    )
    assert before == [], f"a window ending an hour before the request listed {len(before)} id(s)"
    after = _listed(
        cd, app, first,
        createTimeRange={"start": clock_after + hour, "end": clock_after + 2 * hour},
    )
    assert after == [], f"a window starting an hour after the request listed {len(after)} id(s)"

    combined = _listed(
        cd, app, first,
        includeOnlyStatuses=["Failed"],
        createTimeRange=around,
    )
    assert combined == [mine_id], (
        f"status and time filters together listed {len(combined)} id(s), expected the one match"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
