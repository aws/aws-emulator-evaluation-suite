"""list-matching-jobs-run-listing-and-missing-workflow-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-matching-jobs-run-listing-and-missing-workflow-rejected"
GROUP = "data-plane"
SERVICES = ["entityresolution"]

_TAG_VALUE = "entityresolution"
_JOB_BUDGET_S = 1200.0
_SETUP_BUDGET_S = 120.0
_TERMINAL = ("SUCCEEDED", "FAILED")

_ROWS = (
    "rid,fullname,phone\n"
    "a1,Avery Lane,+15550100\n"
    "a2,Avery L,+15550100\n"
    "b1,Blair Moss,+15550199\n"
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90.0))


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _own_bucket(ctx, s3, label: str) -> str:
    bucket = ctx.unique_name(f"sim2real-erlj-{label}-").lower()
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG_VALUE}]})
    return bucket


def _job_ids(er, workflow: str) -> dict:
    """Every job ListMatchingJobs reports for ``workflow``, by jobId, across all pages."""
    found = {}
    token = None
    while True:
        page = er.list_matching_jobs(workflowName=workflow, **({"nextToken": token} if token else {}))
        for job in page.get("jobs", []):
            found[job["jobId"]] = job
        token = page.get("nextToken")
        if not token:
            return found


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)`` holds, backing off from 2 s; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _create_after_role_visible(fn, attempts: int = 10):
    """Run ``fn`` again while a new role is still refused as not assumable (IAM propagation)."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"no attempt left after {attempts}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMatchingJobs refuses a workflow name never created, and the same name once deleted, with
    ResourceNotFoundException; on the check's own workflow it lists nothing before a run and then
    exactly the started job, reporting the SUCCEEDED status GetMatchingJob reaches."""
    er = ctx.client("entityresolution")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")

    source = _own_bucket(ctx, s3, "src")
    sink = _own_bucket(ctx, s3, "dst")
    s3.put_object(Bucket=source, Key="people/rows.csv", Body=_ROWS.encode())

    database = ctx.unique_name("sim2real_erlj_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": _TAG_VALUE})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d), "EntityNotFoundException"))
    table = "people"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
            "StorageDescriptor": {
                "Location": f"s3://{source}/people/",
                "Columns": [{"Name": c, "Type": "string"} for c in ("rid", "fullname", "phone")],
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )
    ctx.on_cleanup(
        _teardown(lambda d=database, t=table: glue.delete_table(DatabaseName=d, Name=t), "EntityNotFoundException")
    )

    role_name = ctx.unique_name("sim2real-erlj-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "entityresolution.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN not naming the role created: {role_arn!r}"
    )
    glue_arns = [
        f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog",
        f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{database}",
        f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}",
    ]
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{source}", f"arn:aws:s3:::{source}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{sink}", f"arn:aws:s3:::{sink}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartitions"],
                "Resource": glue_arns,
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="read-source-write-sink", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="read-source-write-sink"),
            "NoSuchEntity",
        )
    )

    schema = ctx.unique_name("sim2real-erlj-schema-")
    er.create_schema_mapping(
        schemaName=schema,
        mappedInputFields=[
            {"fieldName": "rid", "type": "UNIQUE_ID"},
            {"fieldName": "fullname", "type": "NAME", "matchKey": "fullname"},
            {"fieldName": "phone", "type": "PHONE_NUMBER", "matchKey": "phone"},
        ],
        tags={"sim2real": _TAG_VALUE},
    )
    ctx.on_cleanup(_teardown(lambda s=schema: er.delete_schema_mapping(schemaName=s), "ResourceNotFoundException"))

    workflow = ctx.unique_name("sim2real-erlj-wf-")
    _create_after_role_visible(
        lambda: er.create_matching_workflow(
            workflowName=workflow,
            inputSourceConfig=[
                {"inputSourceARN": f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}",
                 "schemaName": schema}
            ],
            outputSourceConfig=[
                {"outputS3Path": f"s3://{sink}/matches",
                 "output": [{"name": "rid"}, {"name": "fullname"}, {"name": "phone"}]}
            ],
            resolutionTechniques={
                "resolutionType": "RULE_MATCHING",
                "ruleBasedProperties": {
                    "attributeMatchingModel": "ONE_TO_ONE",
                    "rules": [{"ruleName": "samePhone", "matchingKeys": ["phone"]}],
                },
            },
            roleArn=role_arn,
            tags={"sim2real": _TAG_VALUE},
        )
    )
    ctx.on_cleanup(
        _teardown(lambda w=workflow: er.delete_matching_workflow(workflowName=w), "ResourceNotFoundException")
    )

    # A name no workflow ever had: refused, while the own workflow (its legal neighbour) lists nothing yet.
    never_created = ctx.unique_name("sim2real-erlj-absent-")
    expected_missing = ("ResourceNotFoundException", "Workflow not found.")
    got = _refusal(lambda: er.list_matching_jobs(workflowName=never_created))
    assert got == expected_missing, f"ListMatchingJobs on a name never created: expected {expected_missing!r}, got {got!r}"
    before = _job_ids(er, workflow)
    assert before == {}, f"a workflow that never ran must list no jobs, got {sorted(before)!r}"

    job_id = _create_after_role_visible(lambda: er.start_matching_job(workflowName=workflow))["jobId"]
    # The workflow cannot be deleted while its job runs, so the delete above waits for a terminal status.
    ctx.on_cleanup(
        _teardown(
            lambda w=workflow, j=job_id: _until(
                lambda: er.get_matching_job(workflowName=w, jobId=j)["status"],
                lambda s: s in _TERMINAL,
                _cap(ctx, _JOB_BUDGET_S),
                "the started job reaching a terminal status",
            ),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(job_id, str) and re.fullmatch(r"[a-f0-9]{32}", job_id), (
        f"StartMatchingJob returned a jobId outside the documented 32-hex-digit form: {job_id!r}"
    )

    listed = _until(lambda: _job_ids(er, workflow), lambda jobs: job_id in jobs, _cap(ctx, _SETUP_BUDGET_S),
                    "the started job appearing in ListMatchingJobs")
    assert set(listed) == {job_id}, f"the own workflow ran one job; ListMatchingJobs listed {sorted(listed)!r}"

    final = _until(lambda: er.get_matching_job(workflowName=workflow, jobId=job_id),
                   lambda job: job["status"] in _TERMINAL, _cap(ctx, _JOB_BUDGET_S),
                   "GetMatchingJob reaching a terminal status")
    assert final["status"] == "SUCCEEDED", f"the job ended {final['status']!r}: {final.get('errorDetails')!r}"
    settled = _until(lambda: _job_ids(er, workflow), lambda jobs: jobs.get(job_id, {}).get("status") == "SUCCEEDED",
                     _cap(ctx, _SETUP_BUDGET_S), "ListMatchingJobs reporting the job SUCCEEDED")
    assert set(settled) == {job_id}, f"after the run ListMatchingJobs listed {sorted(settled)!r}"

    # Once the workflow is deleted its name is refused exactly as one never created.
    er.delete_matching_workflow(workflowName=workflow)
    gone = _refusal(lambda: er.get_matching_workflow(workflowName=workflow))
    assert gone == ("ResourceNotFoundException", "MatchingWorkflow Not Found"), f"GetMatchingWorkflow after delete: {gone!r}"
    after = _refusal(lambda: er.list_matching_jobs(workflowName=workflow))
    assert after == expected_missing, f"ListMatchingJobs on the deleted workflow: expected {expected_missing!r}, got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
