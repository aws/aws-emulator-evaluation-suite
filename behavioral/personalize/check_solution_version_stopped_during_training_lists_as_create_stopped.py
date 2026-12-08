"""solution-version-stopped-during-training-lists-as-create-stopped."""
from __future__ import annotations

import json
import random
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "solution-version-stopped-during-training-lists-as-create-stopped"
GROUP = "training-lifecycle"
SERVICES = ["personalize"]

_RECIPE_ARN = "arn:aws:personalize:::recipe/aws-user-personalization"
_ACTIVE_WAIT_S = 300
_IMPORT_WAIT_S = 1500
_STOP_WAIT_S = 900
_GONE_WAIT_S = 600
_SOLUTION_GONE_WAIT_S = 1500
_IN_TRAINING = {"CREATE PENDING", "CREATE IN_PROGRESS", "CREATE STOPPING"}
_TERMINAL_VERSION = {"ACTIVE", "CREATE FAILED", "CREATE STOPPED"}


def _bounded(ctx, wanted_s: float) -> float:
    """The wait ``wanted_s`` capped by what is left of the check's budget, with a floor."""
    left = ctx.time_left()
    if left is None:
        return wanted_s
    return max(30.0, min(wanted_s, left - 20.0))


def _poll(read, done, fail, budget_s: float, label: str):
    """Read until ``done(value)``; a value in ``fail`` or an exhausted budget raises."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if value in fail:
            raise AssertionError(f"{label} reached {value!r} instead of the awaited state")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {value!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_until_gone(ctx, delete, describe, label: str, wait_s: float = _GONE_WAIT_S) -> None:
    """Issue ``delete`` and poll ``describe`` until the resource is not found."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def state():
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise
        return "PRESENT"

    _poll(state, lambda s: s == "GONE", set(), _bounded(ctx, wait_s), label)


def _settle_version(ctx, pz, version_arn: str) -> None:
    """Stop the version if it is still training and wait for a terminal state."""
    try:
        status = pz.describe_solution_version(solutionVersionArn=version_arn)["solutionVersion"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status in {"CREATE PENDING", "CREATE IN_PROGRESS"}:
        pz.stop_solution_version_creation(solutionVersionArn=version_arn)
    _poll(
        lambda: pz.describe_solution_version(solutionVersionArn=version_arn)["solutionVersion"]["status"],
        lambda s: s in _TERMINAL_VERSION,
        set(),
        _bounded(ctx, _STOP_WAIT_S),
        "solution version during cleanup",
    )


def _interactions_csv() -> str:
    """Interactions for 50 users, 25 distinct items each, from a fixed seed."""
    rng = random.Random(20240611)
    rows = ["USER_ID,ITEM_ID,EVENT_TYPE,TIMESTAMP"]
    stamp = 1700000000
    for user in range(50):
        for item in rng.sample(range(120), 25):
            stamp += 37
            rows.append(f"user{user:03d},item{item:03d},click,{stamp}")
    return "\n".join(rows) + "\n"


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="read-training-data")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _listed_versions(pz, solution_arn: str) -> dict:
    pages = pz.get_paginator("list_solution_versions").paginate(solutionArn=solution_arn)
    return {v["solutionVersionArn"]: v for page in pages for v in page["solutionVersions"]}


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A training solution version is listed under its solution, and once its creation is stopped
    it settles in CREATE_STOPPED, both described and listed, keeping the tags it was created with.
    """
    pz = ctx.client("personalize")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    region = ctx.region
    marker = [{"tagKey": "sim2real", "tagValue": CHECK}]

    bucket = ctx.unique_name("sim2real-behav-pz-data-")
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arns = [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "personalize.amazonaws.com"},
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": bucket_arns,
            }],
        }),
    )
    s3.put_object(Bucket=bucket, Key="clicks/interactions.csv", Body=_interactions_csv().encode())

    role = ctx.unique_name("sim2real-behav-pz-reader-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "personalize.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-training-data",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": bucket_arns,
            }],
        }),
    )

    schema_arn = pz.create_schema(
        name=ctx.unique_name("sim2real-behav-pz-clicks-"),
        schema=json.dumps({
            "type": "record",
            "name": "Interactions",
            "namespace": "com.amazonaws.personalize.schema",
            "fields": [
                {"name": "USER_ID", "type": "string"},
                {"name": "ITEM_ID", "type": "string"},
                {"name": "EVENT_TYPE", "type": "string"},
                {"name": "TIMESTAMP", "type": "long"},
            ],
            "version": "1.0",
        }),
    )["schemaArn"]
    ctx.on_cleanup(_teardown(lambda: pz.delete_schema(schemaArn=schema_arn), "ResourceNotFoundException"))

    group_arn = pz.create_dataset_group(name=ctx.unique_name("sim2real-behav-pz-grp-"), tags=marker)[
        "datasetGroupArn"
    ]
    ctx.on_cleanup(lambda: _delete_until_gone(
        ctx,
        lambda: pz.delete_dataset_group(datasetGroupArn=group_arn),
        lambda: pz.describe_dataset_group(datasetGroupArn=group_arn),
        "dataset group deletion",
    ))
    _poll(
        lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"]["status"],
        lambda s: s == "ACTIVE", {"CREATE FAILED"}, _bounded(ctx, _ACTIVE_WAIT_S), "dataset group",
    )

    dataset_arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-behav-pz-ds-"),
        schemaArn=schema_arn,
        datasetGroupArn=group_arn,
        datasetType="Interactions",
        tags=marker,
    )["datasetArn"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        ctx,
        lambda: pz.delete_dataset(datasetArn=dataset_arn),
        lambda: pz.describe_dataset(datasetArn=dataset_arn),
        "dataset deletion",
    ))
    _poll(
        lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"]["status"],
        lambda s: s == "ACTIVE", {"CREATE FAILED"}, _bounded(ctx, _ACTIVE_WAIT_S), "dataset",
    )

    # The role was created before the waits above; a refusal of a role not yet assumable is retried.
    job_arn = None
    for attempt in range(6):
        try:
            job_arn = pz.create_dataset_import_job(
                jobName=ctx.unique_name("sim2real-behav-pz-load-"),
                datasetArn=dataset_arn,
                dataSource={"dataLocation": f"s3://{bucket}/clicks/interactions.csv"},
                roleArn=role_arn,
                importMode="FULL",
                tags=marker,
            )["datasetImportJobArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 5:
                raise
            time.sleep(5 * 2**attempt)
    _poll(
        lambda: pz.describe_dataset_import_job(datasetImportJobArn=job_arn)["datasetImportJob"]["status"],
        lambda s: s == "ACTIVE", {"CREATE FAILED"}, _bounded(ctx, _IMPORT_WAIT_S), "dataset import job",
    )

    solution_name = ctx.unique_name("sim2real-behav-pz-sol-")
    solution_arn = pz.create_solution(
        name=solution_name,
        datasetGroupArn=group_arn,
        recipeArn=_RECIPE_ARN,
        performAutoTraining=False,
        tags=marker,
    )["solutionArn"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        ctx,
        lambda: pz.delete_solution(solutionArn=solution_arn),
        lambda: pz.describe_solution(solutionArn=solution_arn),
        "solution deletion",
    ))
    _poll(
        lambda: pz.describe_solution(solutionArn=solution_arn)["solution"]["status"],
        lambda s: s == "ACTIVE", {"CREATE FAILED"}, _bounded(ctx, _ACTIVE_WAIT_S), "solution",
    )

    version_tags = [{"tagKey": "stage", "tagValue": "trial"}]
    version_arn = pz.create_solution_version(
        solutionArn=solution_arn, trainingMode="FULL", tags=version_tags + marker
    )["solutionVersionArn"]
    ctx.on_cleanup(lambda: _settle_version(ctx, pz, version_arn))
    shape = rf"^arn:[a-z-]+:personalize:{re.escape(region)}:{ctx.account}:solution/{re.escape(solution_name)}/[A-Za-z0-9]+$"
    assert re.match(shape, version_arn), f"solution version ARN has an unexpected form: {version_arn!r}"

    listed = _poll(
        lambda: _listed_versions(pz, solution_arn),
        lambda v: version_arn in v, set(), _bounded(ctx, _ACTIVE_WAIT_S), "solution version listing",
    )
    assert set(listed) == {version_arn}, f"the solution lists versions {sorted(listed)!r}, not only its own one"
    entry = listed[version_arn]
    assert entry.get("trainingMode") == "FULL", f"listed trainingMode is {entry.get('trainingMode')!r}"
    assert entry.get("trainingType") == "MANUAL", f"listed trainingType is {entry.get('trainingType')!r}"

    stopped = pz.stop_solution_version_creation(solutionVersionArn=version_arn)
    extra = sorted(k for k in stopped if k != "ResponseMetadata")
    assert extra == [], f"StopSolutionVersionCreation returned members {extra!r}, expected an empty body"

    final = _poll(
        lambda: pz.describe_solution_version(solutionVersionArn=version_arn)["solutionVersion"]["status"],
        lambda s: s not in _IN_TRAINING, set(), _bounded(ctx, _STOP_WAIT_S), "stopped solution version",
    )
    assert final == "CREATE STOPPED", f"a stopped solution version settled in {final!r}, not CREATE STOPPED"
    described = pz.describe_solution_version(solutionVersionArn=version_arn)["solutionVersion"]
    assert described["solutionArn"] == solution_arn, (
        f"the stopped version names solution {described['solutionArn']!r}, not its own"
    )
    assert described.get("trainingMode") == "FULL", f"described trainingMode is {described.get('trainingMode')!r}"

    relisted = _poll(
        lambda: _listed_versions(pz, solution_arn),
        lambda v: v.get(version_arn, {}).get("status") == "CREATE STOPPED",
        set(), _bounded(ctx, _ACTIVE_WAIT_S), "stopped version in the listing",
    )
    assert set(relisted) == {version_arn}, f"after the stop the solution lists {sorted(relisted)!r}"

    held = {t["tagKey"]: t["tagValue"] for t in pz.list_tags_for_resource(resourceArn=version_arn)["tags"]}
    created_with = {t["tagKey"]: t["tagValue"] for t in version_tags + marker}
    assert held == created_with, f"the stopped version carries tags {held!r}, not {created_with!r}"

    # A solution deletes slowly; deleting it here keeps the teardown inside its own budget.
    _delete_until_gone(
        ctx,
        lambda: pz.delete_solution(solutionArn=solution_arn),
        lambda: pz.describe_solution(solutionArn=solution_arn),
        "solution deletion",
        _SOLUTION_GONE_WAIT_S,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
