"""create-workflow-definition-version-id-pins-older-object-version."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "create-workflow-definition-version-id-pins-older-object-version"
GROUP = "data-plane"
SERVICES = ["mwaa-serverless", "s3"]

_FINAL_RUN_STATES = ("SUCCESS", "FAILED", "TIMEOUT", "STOPPED")
_DUCKDB_OPERATOR = "airflow.providers.duckdb.operators.duckdb.DuckDBExecuteQueryOperator"
_S3_VERSION_ID = r"[A-Za-z0-9._-]{16,}"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DefinitionS3Location VersionId pins the workflow to that S3 object version: after a newer
    version is written to the same key, a run executes the pinned definition's task, not the newer.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/custom-code-operators.html
    """
    s3 = ctx.client("s3")
    flows = ctx.client("mwaa-serverless")
    bucket = _own_bucket(ctx, s3)
    group = _own_log_group(ctx)
    role_arn = _execution_role(ctx, bucket, group)

    key = "definitions/pinned.yaml"
    older = s3.put_object(
        Bucket=bucket, Key=key, Body=_marker_dag("sim2real_pin", bucket, "older").encode()
    )["VersionId"]
    newer = s3.put_object(
        Bucket=bucket, Key=key, Body=_marker_dag("sim2real_pin", bucket, "newer").encode()
    )["VersionId"]
    assert all(re.fullmatch(_S3_VERSION_ID, v) for v in (older, newer)) and older != newer, (
        f"a versioned bucket gives each write its own VersionId, got older={older!r} newer={newer!r}"
    )

    arn = _create_workflow(
        ctx,
        flows,
        Name=ctx.unique_name("sim2real-xsvc-mwaas-pin-"),
        DefinitionS3Location={"Bucket": bucket, "ObjectKey": key, "VersionId": older},
        RoleArn=role_arn,
        LoggingConfiguration={"LogGroupName": group},
        Tags={"sim2real": CHECK},
    )

    stored = flows.get_workflow(WorkflowArn=arn)["DefinitionS3Location"]
    assert stored == {"Bucket": bucket, "ObjectKey": key, "VersionId": older}, (
        f"GetWorkflow should echo the pinned definition location, got {stored!r}"
    )

    run_id = _start_run(flows, arn)
    detail = _await_final(ctx, flows, arn, [run_id])[run_id]
    assert detail["RunState"] == "SUCCESS", (
        f"the pinned definition's task writes one CSV and should succeed, got "
        f"RunState={detail['RunState']!r} ErrorMessage={detail.get('ErrorMessage')!r}"
    )

    written = _keys_under(s3, bucket, "out/")
    assert written == ["out/older.csv"], (
        f"only the pinned (older) definition should have run, so only out/older.csv is expected; "
        f"the bucket holds {written!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="out/older.csv")["Body"].read().decode()
    assert body.split() == ["marker", "older"], f"unexpected CSV written by the task: {body!r}"


def _marker_dag(dag_id, bucket, marker):
    sql = f"COPY (SELECT '{marker}' AS marker) TO 's3://{bucket}/out/{marker}.csv' (FORMAT csv, HEADER true)"
    return (
        f"{dag_id}:\n"
        "  default_args:\n"
        "    retries: 0\n"
        "  schedule: null\n"
        "  tasks:\n"
        "    write_marker:\n"
        f"      operator: {_DUCKDB_OPERATOR}\n"
        f"      sql: {json.dumps(sql)}\n"
    )


def _gone(fn, *codes):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _own_bucket(ctx, s3):
    """A private, versioned bucket that holds the definitions and the task output."""
    name = ctx.unique_name("sim2real-xsvc-mwaas-pin-").lower()[:63].rstrip("-")
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)

    def empty_and_delete():
        def purge():
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                doomed = [
                    {"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
                ]
                if doomed:
                    errors = s3.delete_objects(Bucket=name, Delete={"Objects": doomed}).get("Errors")
                    if errors:
                        raise AssertionError(f"{len(errors)} object version(s) were not deleted")
            s3.delete_bucket(Bucket=name)

        _gone(purge, "NoSuchBucket")

    ctx.on_cleanup(empty_and_delete)
    s3.put_public_access_block(
        Bucket=name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _own_log_group(ctx):
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-mwaas-pin-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_log_group(logs, name))
    return name


def _drop_log_group(logs, name, budget_s=60.0):
    """Delete the group until three reads in a row no longer list it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(2.0)


def _execution_role(ctx, bucket, group):
    """A role the service assumes, allowed only this bucket and this log group."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-mwaas-pin-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "airflow-serverless.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove_role():
        _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="workflow-access"), "NoSuchEntity")
        _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")

    ctx.on_cleanup(remove_role)
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": f"arn:aws:s3:::{bucket}",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                "Resource": [group_arn, f"{group_arn}:*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="workflow-access", PolicyDocument=json.dumps(access))
    return arn


def _create_workflow(ctx, flows, **request):
    """CreateWorkflow, retried while a role made moments ago is still refused as not yet usable."""
    pause = 2.0
    for attempt in range(10):
        try:
            arn = flows.create_workflow(**request)["WorkflowArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    ctx.on_cleanup(lambda a=arn: _delete_workflow(flows, a))
    pattern = (
        rf"arn:aws[a-z-]*:airflow-serverless:{re.escape(ctx.region)}:{ctx.account}:"
        rf"workflow/{re.escape(request['Name'])}-[a-zA-Z0-9]{{10}}"
    )
    assert re.fullmatch(pattern, arn), f"unexpected WorkflowArn shape: {arn!r}"
    return arn


def _delete_workflow(flows, arn, budget_s=300.0):
    """Stop any run still open, delete the workflow once none is, then wait until it no longer reads."""
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        _stop_open_runs(flows, arn)
        try:
            flows.delete_workflow(WorkflowArn=arn)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "ResourceNotFoundException":
                return
            busy = err["Code"] == "ValidationException" and "in progress" in err.get("Message", "")
            if not busy or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    while True:
        try:
            flows.get_workflow(WorkflowArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow still readable {budget_s}s after DeleteWorkflow")
        time.sleep(2.0)


def _stop_open_runs(flows, arn):
    """StopWorkflowRun on each run of this workflow that has not reached a final state."""
    for page in flows.get_paginator("list_workflow_runs").paginate(WorkflowArn=arn):
        for run in page["WorkflowRuns"]:
            if run["RunDetailSummary"]["Status"] in _FINAL_RUN_STATES:
                continue
            try:
                flows.stop_workflow_run(WorkflowArn=arn, RunId=run["RunId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    state = flows.get_workflow_run(WorkflowArn=arn, RunId=run["RunId"])["RunDetail"]["RunState"]
                    if state not in _FINAL_RUN_STATES + ("STOPPING",):
                        raise


def _start_run(flows, arn, **extra):
    """StartWorkflowRun, retried while the service cannot assume the new role yet."""
    pause = 2.0
    for attempt in range(10):
        try:
            run_id = flows.start_workflow_run(WorkflowArn=arn, **extra)["RunId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            retry = err["Code"] == "ValidationException" and "assume" in err.get("Message", "")
            if not retry or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    assert re.fullmatch(r"[a-zA-Z0-9]+[a-zA-Z0-9.\-_]*", run_id) and len(run_id) <= 255, (
        f"RunId does not match the documented IdString form: {run_id!r}"
    )
    return run_id


def _await_final(ctx, flows, arn, run_ids):
    """Poll each run until it reaches a final RunState; backs off from 2 s."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(90.0, left - 120.0)
    done, pause = {}, 2.0
    while True:
        for rid in run_ids:
            if rid not in done:
                detail = flows.get_workflow_run(WorkflowArn=arn, RunId=rid)["RunDetail"]
                if detail["RunState"] in _FINAL_RUN_STATES:
                    done[rid] = detail
        if len(done) == len(run_ids):
            return done
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(run_ids) - len(done)} run(s) never reached a final state")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _keys_under(s3, bucket, prefix):
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(keys)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
