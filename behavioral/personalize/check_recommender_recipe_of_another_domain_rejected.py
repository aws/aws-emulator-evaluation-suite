"""recommender-recipe-of-another-domain-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recommender-recipe-of-another-domain-rejected"
GROUP = "recommender"
SERVICES = ["personalize"]

_NOT_FOUND = "ResourceNotFoundException"
_RUNNING = ("CREATE PENDING", "CREATE IN_PROGRESS")
_VIDEO_RECIPE = "arn:aws:personalize:::recipe/aws-vod-top-picks"
_CUSTOM_RECIPE = "arn:aws:personalize:::recipe/aws-sims"
_SHOP_RECIPE = "arn:aws:personalize:::recipe/aws-ecomm-popular-items-by-views"
_SYSTEM_TAG = {"tagKey": "aws:reserved-key", "tagValue": "1"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused ``call``; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _cap(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    left = 1700.0 if left is None else left
    return max(5.0, min(wanted_s, left - 120.0))


def _await(read, done, timeout_s: float, interval_s: float, what: str):
    """Poll ``read()`` until it returns a value in ``done``; raise on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        seen = read()
        if seen in done:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r} after {timeout_s:.0f}s")
        time.sleep(interval_s)  # poll-interval: an import takes minutes


def _absent(read, timeout_s: float = 600.0) -> None:
    """Poll a describe until it answers ResourceNotFoundException."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOT_FOUND:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still readable after {timeout_s:.0f}s of deleting")
        time.sleep(5)  # poll-interval: deletes take a minute or more


def _imports(pz, dataset_arn: str) -> list:
    pages = pz.get_paginator("list_dataset_import_jobs").paginate(datasetArn=dataset_arn)
    return [j for page in pages for j in page["datasetImportJobs"]]


def _remove_dataset(pz, dataset_arn: str) -> None:
    """Wait out any running import of the dataset, delete it and wait until it is gone."""
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        if not any(j["status"] in _RUNNING for j in _imports(pz, dataset_arn)):
            break
        time.sleep(15)  # poll-interval: an import runs for minutes
    pz.delete_dataset(datasetArn=dataset_arn)
    _absent(lambda: pz.describe_dataset(datasetArn=dataset_arn))


def _remove_recommender(pz, arn: str) -> None:
    """Delete a recommender a refused create would otherwise have left, once it stops creating."""
    _await(lambda: pz.describe_recommender(recommenderArn=arn)["recommender"]["status"],
           ("ACTIVE", "CREATE FAILED"), 1500.0, 30, "recommender before its delete")
    pz.delete_recommender(recommenderArn=arn)
    _absent(lambda: pz.describe_recommender(recommenderArn=arn), 1200.0)


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateRecommender on an ECOMMERCE group is refused before any interactions import, then for
    a VIDEO_ON_DEMAND recipe as a domain mismatch (even beside a system tag key, the only refusal of a
    matching ECOMMERCE recipe) and for a custom recipe; the group lists no recommender afterwards.
    """
    pz = ctx.client("personalize")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    pz_tags = [{"tagKey": "sim2real", "tagValue": CHECK}]

    bucket = ctx.unique_name("sim2real-pzdomain-").lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    bucket_arns = [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": bucket_arns,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    rows = ["USER_ID,ITEM_ID,TIMESTAMP,EVENT_TYPE"]
    rows += [f"shopper{n % 40},sku{(n * 3) % 29},{1695000000 + n * 120},View" for n in range(1200)]
    s3.put_object(Bucket=bucket, Key="views/interactions.csv", Body=("\n".join(rows) + "\n").encode())

    role_name = ctx.unique_name("sim2real-pzdomain-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "personalize.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"the created role ARN has the wrong form: {role_arn!r}")
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role_name, PolicyName="read-views", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                       "Resource": bucket_arns}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-views"), "NoSuchEntity"))

    schema_name = ctx.unique_name("sim2real-pzdomain-")
    schema_arn = pz.create_schema(
        name=schema_name, domain="ECOMMERCE",
        schema=json.dumps({"type": "record", "name": "Interactions",
                           "namespace": "com.amazonaws.personalize.schema",
                           "fields": [{"name": "USER_ID", "type": "string"},
                                      {"name": "ITEM_ID", "type": "string"},
                                      {"name": "TIMESTAMP", "type": "long"},
                                      {"name": "EVENT_TYPE", "type": "string"}],
                           "version": "1.0"}),
    )["schemaArn"]
    ctx.on_cleanup(_teardown(lambda: pz.delete_schema(schemaArn=schema_arn), _NOT_FOUND))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}:schema/"
        rf"{re.escape(schema_name)}", schema_arn), f"the schema ARN has the wrong form: {schema_arn!r}"

    group_name = ctx.unique_name("sim2real-pzdomain-")
    group_arn = pz.create_dataset_group(name=group_name, domain="ECOMMERCE", tags=pz_tags)[
        "datasetGroupArn"]
    ctx.on_cleanup(_teardown(
        lambda: (pz.delete_dataset_group(datasetGroupArn=group_arn),
                 _absent(lambda: pz.describe_dataset_group(datasetGroupArn=group_arn))),
        _NOT_FOUND))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}:dataset-group/"
        rf"{re.escape(group_name)}", group_arn), f"dataset group ARN has the wrong form: {group_arn!r}"
    status = _await(lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"]["status"],
                    ("ACTIVE", "CREATE FAILED"), _cap(ctx, 300), 2, "dataset group")
    assert status == "ACTIVE", f"the ECOMMERCE dataset group ended {status!r}, expected ACTIVE"

    dataset_arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-pzdomain-"), datasetGroupArn=group_arn,
        schemaArn=schema_arn, datasetType="Interactions", tags=pz_tags,
    )["datasetArn"]
    ctx.on_cleanup(_teardown(lambda: _remove_dataset(pz, dataset_arn), _NOT_FOUND))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}:dataset/"
        rf"{re.escape(group_name)}/INTERACTIONS", dataset_arn), (
        f"the interactions dataset ARN has the wrong form: {dataset_arn!r}")
    status = _await(lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"]["status"],
                    ("ACTIVE", "CREATE FAILED"), _cap(ctx, 300), 2, "dataset")
    assert status == "ACTIVE", f"the interactions dataset ended {status!r}, expected ACTIVE"

    before_name = ctx.unique_name("sim2real-pzdomain-")
    before_arn = f"arn:{partition}:personalize:{ctx.region}:{ctx.account}:recommender/{before_name}"
    ctx.on_cleanup(_teardown(lambda: _remove_recommender(pz, before_arn), _NOT_FOUND))
    got = _refusal(lambda: pz.create_recommender(
        name=before_name, datasetGroupArn=group_arn, recipeArn=_VIDEO_RECIPE, tags=pz_tags))
    assert got == ("InvalidInputException",
                   "Dataset group must contain an INTERACTIONS dataset with successfully completed "
                   "dataset import job or EVENT_INTERACTIONS"), (
        f"a recommender on a group with no imported interactions answered {got!r}")

    job_name = ctx.unique_name("sim2real-pzdomain-")
    job_arn = pz.create_dataset_import_job(
        jobName=job_name, datasetArn=dataset_arn,
        dataSource={"dataLocation": f"s3://{bucket}/views/interactions.csv"}, roleArn=role_arn,
        tags=pz_tags,
    )["datasetImportJobArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}:dataset-import-job/"
        rf"{re.escape(job_name)}", job_arn), f"the import job ARN has the wrong form: {job_arn!r}"
    status = _await(
        lambda: pz.describe_dataset_import_job(datasetImportJobArn=job_arn)["datasetImportJob"]["status"],
        ("ACTIVE", "CREATE FAILED"), _cap(ctx, 900), 10, "interactions import")
    job = pz.describe_dataset_import_job(datasetImportJobArn=job_arn)["datasetImportJob"]
    assert status == "ACTIVE", (
        f"the interactions import ended {status!r} ({job.get('failureReason')!r}), expected ACTIVE")

    video_name = ctx.unique_name("sim2real-pzdomain-")
    video_arn = f"arn:{partition}:personalize:{ctx.region}:{ctx.account}:recommender/{video_name}"
    ctx.on_cleanup(_teardown(lambda: _remove_recommender(pz, video_arn), _NOT_FOUND))
    got = _refusal(lambda: pz.create_recommender(
        name=video_name, datasetGroupArn=group_arn, recipeArn=_VIDEO_RECIPE, tags=pz_tags))
    assert got == ("InvalidInputException",
                   f"Schema {schema_arn} domain must match recipe {_VIDEO_RECIPE} domain."), (
        f"a VIDEO_ON_DEMAND recipe on the ECOMMERCE group answered {got!r}")

    video_tagged = ctx.unique_name("sim2real-pzdomain-")
    video_tagged_arn = f"arn:{partition}:personalize:{ctx.region}:{ctx.account}:recommender/{video_tagged}"
    ctx.on_cleanup(_teardown(lambda: _remove_recommender(pz, video_tagged_arn), _NOT_FOUND))
    got = _refusal(lambda: pz.create_recommender(
        name=video_tagged, datasetGroupArn=group_arn, recipeArn=_VIDEO_RECIPE,
        tags=pz_tags + [_SYSTEM_TAG]))
    assert got == ("InvalidInputException",
                   f"Schema {schema_arn} domain must match recipe {_VIDEO_RECIPE} domain."), (
        f"a VIDEO_ON_DEMAND recipe with a system tag key on the ECOMMERCE group answered {got!r}")

    shop_name = ctx.unique_name("sim2real-pzdomain-")
    shop_arn = f"arn:{partition}:personalize:{ctx.region}:{ctx.account}:recommender/{shop_name}"
    ctx.on_cleanup(_teardown(lambda: _remove_recommender(pz, shop_arn), _NOT_FOUND))
    got = _refusal(lambda: pz.create_recommender(
        name=shop_name, datasetGroupArn=group_arn, recipeArn=_SHOP_RECIPE,
        tags=pz_tags + [_SYSTEM_TAG]))
    assert got == ("ValidationException",
                   f"Tag with key {_SYSTEM_TAG['tagKey']} is a system tag and is not allowed"), (
        f"a matching ECOMMERCE recipe with a system tag key answered {got!r}")

    custom_name = ctx.unique_name("sim2real-pzdomain-")
    custom_arn = f"arn:{partition}:personalize:{ctx.region}:{ctx.account}:recommender/{custom_name}"
    ctx.on_cleanup(_teardown(lambda: _remove_recommender(pz, custom_arn), _NOT_FOUND))
    got = _refusal(lambda: pz.create_recommender(
        name=custom_name, datasetGroupArn=group_arn, recipeArn=_CUSTOM_RECIPE, tags=pz_tags))
    assert got == ("InvalidInputException",
                   f"Recommender creation with {_CUSTOM_RECIPE} recipe is not supported."), (
        f"a custom recipe on the ECOMMERCE group answered {got!r}")

    pages = pz.get_paginator("list_recommenders").paginate(datasetGroupArn=group_arn)
    listed = [r["name"] for page in pages for r in page["recommenders"]]
    assert listed == [], f"the refused recommenders left entries in the group: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
