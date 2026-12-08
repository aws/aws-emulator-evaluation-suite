"""solution-create-accepted-only-after-interactions-import-completes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "solution-create-accepted-only-after-interactions-import-completes"
GROUP = "state"
SERVICES = ["personalize", "s3", "iam"]

_RECIPE = "arn:aws:personalize:::recipe/aws-user-personalization-v2"
_IMPORT_WAIT_S = 1200.0
_RUNNING = ("CREATE PENDING", "CREATE IN_PROGRESS")
_FILTER_EXPRESSION = 'EXCLUDE ItemID WHERE Interactions.EVENT_TYPE IN ("click")'
_NO_DATA_MESSAGE = (
    "Dataset group must contain an INTERACTIONS dataset with successfully completed "
    "dataset import job or EVENT_INTERACTIONS"
)
_SCHEMA = {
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
}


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _poll(ctx, read, done, what: str, floor_s: float = 30.0, cap_s: float = 600.0):
    """Re-read until ``done(value)``; bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _until_active(ctx, read, what: str, cap_s: float = 600.0) -> dict:
    """Poll ``read()`` until its status is ACTIVE; a CREATE FAILED raises at once with its reason."""

    def done(item: dict) -> bool:
        if item["status"] == "CREATE FAILED":
            raise AssertionError(f"{what} ended CREATE FAILED: {item.get('failureReason')!r}")
        return item["status"] == "ACTIVE"

    return _poll(ctx, read, done, f"{what} ACTIVE", cap_s=cap_s)


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_and_wait(ctx, delete, read, what: str) -> None:
    """Delete, then wait until the resource reads not-found."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(ctx, lambda: _gone(read), bool, f"{what} gone", floor_s=20.0)


def _interactions_csv() -> bytes:
    rows = ["USER_ID,ITEM_ID,EVENT_TYPE,TIMESTAMP"]
    base = 1764547200
    for n in range(1000):
        user, item = n % 40, (n * 7) % 60
        rows.append(f"u{user},i{item},{'click' if n % 3 else 'view'},{base + n * 60}")
    return ("\n".join(rows) + "\n").encode()


def _data_bucket(ctx, s3, iam) -> tuple[str, str]:
    """An own tagged bucket holding the CSV, readable by an own tagged role Personalize assumes."""
    bucket = ctx.unique_name("sim2real-behav-pz-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="interactions.csv", Body=_interactions_csv())
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key="interactions.csv"), "NoSuchBucket")
    )
    resources = [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "personalize.amazonaws.com"},
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": resources,
            }],
        }),
    )
    role = ctx.unique_name("sim2real-behav-pz-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "personalize.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", (
        f"role ARN has shape {role_arn.split(':')[:3]!r}"
    )
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-interactions",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": resources,
            }],
        }),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-interactions"),
            "NoSuchEntity",
        )
    )
    _poll(
        ctx,
        lambda: _readable(
            lambda: iam.get_role_policy(RoleName=role, PolicyName="read-interactions"),
            "NoSuchEntity",
        )
        and _readable(lambda: s3.get_bucket_policy(Bucket=bucket), "NoSuchBucketPolicy"),
        bool,
        "role policy and bucket policy readable",
        cap_s=120.0,
    )
    return f"s3://{bucket}/interactions.csv", role_arn


def _readable(read, missing: str) -> bool:
    """True once ``read()`` succeeds; False while it still raises the not-found code ``missing``."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return False
        raise
    return True


def _start_import(pz, name: str, dataset_arn: str, location: str, role_arn: str) -> str:
    """Create the import job, retrying a refusal the call returns while the new role propagates."""
    for attempt in range(8):
        try:
            return pz.create_dataset_import_job(
                jobName=name,
                datasetArn=dataset_arn,
                dataSource={"dataLocation": location},
                roleArn=role_arn,
                importMode="FULL",
                tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
            )["datasetImportJobArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(min(5 * 2**attempt, 30))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A solution and an interaction filter are refused with no import job and while one runs,
    and the same requests are accepted once the import is ACTIVE: each reads ACTIVE as sent,
    lists under its group, and after delete is neither describable nor listed."""
    pz = ctx.client("personalize")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    prefix = f"arn:aws:personalize:{ctx.region}:{ctx.account}"
    marker = [{"tagKey": "sim2real", "tagValue": CHECK}]
    location, role_arn = _data_bucket(ctx, s3, iam)

    group_name = ctx.unique_name("sim2real-behav-pz-dg-")
    group_arn = pz.create_dataset_group(name=group_name, tags=marker)["datasetGroupArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: pz.delete_dataset_group(datasetGroupArn=group_arn), "ResourceNotFoundException"
        )
    )
    assert group_arn == f"{prefix}:dataset-group/{group_name}", (
        f"dataset group ARN has shape {group_arn.split(':')[:3]!r}"
    )
    _until_active(
        ctx,
        lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
        "dataset group",
    )
    schema_name = ctx.unique_name("sim2real-behav-pz-sch-")
    schema_arn = pz.create_schema(name=schema_name, schema=json.dumps(_SCHEMA))["schemaArn"]
    ctx.on_cleanup(
        _teardown(lambda: pz.delete_schema(schemaArn=schema_arn), "ResourceNotFoundException")
    )
    assert schema_arn == f"{prefix}:schema/{schema_name}", (
        f"schema ARN has shape {schema_arn.split(':')[:3]!r}"
    )
    dataset_arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-behav-pz-ds-"),
        datasetGroupArn=group_arn,
        schemaArn=schema_arn,
        datasetType="Interactions",
        tags=marker,
    )["datasetArn"]
    ctx.on_cleanup(
        lambda: _delete_and_wait(
            ctx,
            lambda: pz.delete_dataset(datasetArn=dataset_arn),
            lambda: pz.describe_dataset(datasetArn=dataset_arn),
            "dataset",
        )
    )
    assert dataset_arn == f"{prefix}:dataset/{group_name}/INTERACTIONS", (
        f"dataset ARN has shape {dataset_arn.split(':')[:3]!r}"
    )
    _until_active(
        ctx, lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"], "dataset"
    )

    solution_name = ctx.unique_name("sim2real-behav-pz-sol-")
    solution_tags = [{"tagKey": "purpose", "tagValue": "import-gate"}, *marker]
    solution_request = {
        "name": solution_name,
        "datasetGroupArn": group_arn,
        "recipeArn": _RECIPE,
        "performAutoTraining": False,
        "performHPO": False,
        "tags": solution_tags,
    }
    filter_name = ctx.unique_name("sim2real-behav-pz-flt-")
    filter_request = {
        "name": filter_name,
        "datasetGroupArn": group_arn,
        "filterExpression": _FILTER_EXPRESSION,
        "tags": marker,
    }

    def both_refused(when: str) -> None:
        for what, create in (
            ("solution", lambda: pz.create_solution(**solution_request)),
            ("filter", lambda: pz.create_filter(**filter_request)),
        ):
            refused = _refusal(create)
            assert refused == ("InvalidInputException", _NO_DATA_MESSAGE), (
                f"a {what} {when} gave {refused!r}"
            )
        solutions = pz.list_solutions(datasetGroupArn=group_arn)["solutions"]
        filters = pz.list_filters(datasetGroupArn=group_arn)["Filters"]
        assert solutions == [] and filters == [], (
            f"refused creates {when} left {len(solutions)} solution(s), {len(filters)} filter(s)"
        )

    both_refused("with no import job")

    job_name = ctx.unique_name("sim2real-behav-pz-imp-")
    job_arn = _start_import(pz, job_name, dataset_arn, location, role_arn)

    def read_job() -> dict:
        return pz.describe_dataset_import_job(datasetImportJobArn=job_arn)["datasetImportJob"]

    ctx.on_cleanup(
        lambda: _poll(
            ctx,
            lambda: read_job()["status"],
            lambda s: s in ("ACTIVE", "CREATE FAILED"),
            "import job terminal before its dataset is deleted",
            cap_s=_IMPORT_WAIT_S,
        )
    )
    assert job_arn == f"{prefix}:dataset-import-job/{job_name}", (
        f"import job ARN has shape {job_arn.split(':')[:3]!r}"
    )
    running = read_job()["status"]
    assert running in _RUNNING, f"a just-created import job reads {running!r}"
    both_refused("while the import job runs")
    running = read_job()["status"]
    assert running in _RUNNING, (
        f"the import job read {running!r} after the refusals, so they were not graded mid-import"
    )

    _until_active(ctx, read_job, "import job", cap_s=_IMPORT_WAIT_S)

    solution_arn = pz.create_solution(**solution_request)["solutionArn"]
    ctx.on_cleanup(
        lambda: _delete_and_wait(
            ctx,
            lambda: pz.delete_solution(solutionArn=solution_arn),
            lambda: pz.describe_solution(solutionArn=solution_arn),
            "solution",
        )
    )
    assert solution_arn == f"{prefix}:solution/{solution_name}", (
        f"solution ARN has shape {solution_arn.split(':')[:3]!r}"
    )
    filter_arn = pz.create_filter(**filter_request)["filterArn"]
    ctx.on_cleanup(
        lambda: _delete_and_wait(
            ctx,
            lambda: pz.delete_filter(filterArn=filter_arn),
            lambda: pz.describe_filter(filterArn=filter_arn),
            "filter",
        )
    )
    assert filter_arn == f"{prefix}:filter/{filter_name}", (
        f"filter ARN has shape {filter_arn.split(':')[:3]!r}"
    )

    solution = _until_active(
        ctx, lambda: pz.describe_solution(solutionArn=solution_arn)["solution"], "solution"
    )
    seen = {k: solution.get(k) for k in (
        "name", "datasetGroupArn", "recipeArn", "performAutoTraining", "performHPO", "status"
    )}
    assert seen == {
        "name": solution_name,
        "datasetGroupArn": group_arn,
        "recipeArn": _RECIPE,
        "performAutoTraining": False,
        "performHPO": False,
        "status": "ACTIVE",
    }, f"the solution reads back as {seen!r}"
    flt = _until_active(
        ctx, lambda: pz.describe_filter(filterArn=filter_arn)["filter"], "filter"
    )
    seen = {k: flt.get(k) for k in ("name", "datasetGroupArn", "filterExpression", "status")}
    assert seen == {
        "name": filter_name,
        "datasetGroupArn": group_arn,
        "filterExpression": _FILTER_EXPRESSION,
        "status": "ACTIVE",
    }, f"the filter reads back as {seen!r}"

    listed = [s["solutionArn"] for s in pz.list_solutions(datasetGroupArn=group_arn)["solutions"]]
    assert listed == [solution_arn], f"the group lists {len(listed)} solution(s), expected only its own"
    listed = [f["filterArn"] for f in pz.list_filters(datasetGroupArn=group_arn)["Filters"]]
    assert listed == [filter_arn], f"the group lists {len(listed)} filter(s), expected only its own"
    versions = pz.list_solution_versions(solutionArn=solution_arn)["solutionVersions"]
    assert versions == [], f"a solution with training off has versions: {versions!r}"
    for what, arn, sent in (
        ("solution", solution_arn, solution_tags),
        ("filter", filter_arn, marker),
    ):
        tag_list = pz.list_tags_for_resource(resourceArn=arn)["tags"]
        assert sorted(tag_list, key=str) == sorted(sent, key=str), (
            f"the {what}'s tags read {tag_list!r}"
        )

    _delete_and_wait(
        ctx,
        lambda: pz.delete_filter(filterArn=filter_arn),
        lambda: pz.describe_filter(filterArn=filter_arn),
        "filter",
    )
    _delete_and_wait(
        ctx,
        lambda: pz.delete_solution(solutionArn=solution_arn),
        lambda: pz.describe_solution(solutionArn=solution_arn),
        "solution",
    )
    solutions = pz.list_solutions(datasetGroupArn=group_arn)["solutions"]
    filters = pz.list_filters(datasetGroupArn=group_arn)["Filters"]
    assert solutions == [] and filters == [], (
        f"after delete the group lists {len(solutions)} solution(s), {len(filters)} filter(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
