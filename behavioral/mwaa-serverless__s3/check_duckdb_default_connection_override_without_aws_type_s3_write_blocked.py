"""duckdb-default-connection-override-without-aws-type-s3-write-blocked."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "duckdb-default-connection-override-without-aws-type-s3-write-blocked"
GROUP = "data-plane"
SERVICES = ["mwaa-serverless", "s3"]

_FINAL_RUN_STATES = ("SUCCESS", "FAILED", "TIMEOUT", "STOPPED")
_DUCKDB_OPERATOR = "airflow.providers.duckdb.operators.duckdb.DuckDBExecuteQueryOperator"
_CONN_KEY = "AIRFLOW_CONN_DUCKDB_DEFAULT"


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Setting AIRFLOW_CONN_DUCKDB_DEFAULT to a plain duckdb connection replaces the default for every
    task, so a DuckDB write to S3 loses the execution role and writes nothing; duckdb_aws restores it.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/code-examples-duckdb.html
    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/connections.html
    """
    s3 = ctx.client("s3")
    flows = ctx.client("mwaa-serverless")
    bucket = _own_bucket(ctx, s3)
    group = _own_log_group(ctx)
    role_arn = _execution_role(ctx, bucket, group)

    s3.put_object(Bucket=bucket, Key="definitions/control.yaml",
                  Body=_copy_dag("sim2real_ddb_control", bucket, "control").encode())
    s3.put_object(Bucket=bucket, Key="definitions/override.yaml",
                  Body=_copy_dag("sim2real_ddb_override", bucket, "override").encode())
    common = {"RoleArn": role_arn, "LoggingConfiguration": {"LogGroupName": group},
              "Tags": {"sim2real": CHECK}}
    control_arn = _create_workflow(
        ctx, flows, Name=ctx.unique_name("sim2real-xsvc-mwaas-ddbc-"),
        DefinitionS3Location={"Bucket": bucket, "ObjectKey": "definitions/control.yaml"}, **common,
    )
    plain = json.dumps({"conn_type": "duckdb"})
    override_location = {"Bucket": bucket, "ObjectKey": "definitions/override.yaml"}
    override_arn = _create_workflow(
        ctx, flows, Name=ctx.unique_name("sim2real-xsvc-mwaas-ddbo-"),
        DefinitionS3Location=override_location, Environment={"Variables": {_CONN_KEY: plain}}, **common,
    )
    stored = flows.get_workflow(WorkflowArn=override_arn).get("Environment", {}).get("Variables")
    assert stored == {_CONN_KEY: plain}, f"GetWorkflow should return the override variable, got {stored!r}"

    # One instant, two runs: the control proves the role, bucket and operator work.
    control_run = _start_run(flows, control_arn)
    override_run = _start_run(flows, override_arn)
    control = _await_final(ctx, flows, control_arn, [control_run])[control_run]
    override = _await_final(ctx, flows, override_arn, [override_run])[override_run]
    assert control["RunState"] == "SUCCESS", (
        f"the control run uses duckdb_default as provided and should succeed, got "
        f"{control['RunState']!r} ({control.get('ErrorMessage')!r})"
    )
    assert override["RunState"] == "FAILED", (
        f"a plain duckdb default connection carries no execution role credentials, so its S3 write "
        f"should fail the run; got RunState={override['RunState']!r}"
    )
    written = _keys_under(s3, bucket, "out/")
    assert written == ["out/control.csv"], (
        f"only the control run should have written to S3; the bucket holds {written!r}"
    )

    # Put the documented duckdb_aws type back through the same key: the identical task now writes.
    flows.update_workflow(
        WorkflowArn=override_arn, DefinitionS3Location=override_location, RoleArn=role_arn,
        LoggingConfiguration={"LogGroupName": group},
        Environment={"Variables": {_CONN_KEY: json.dumps({"conn_type": "duckdb_aws"})}},
    )
    restored_run = _start_run(flows, override_arn)
    restored = _await_final(ctx, flows, override_arn, [restored_run])[restored_run]
    assert restored["RunState"] == "SUCCESS", (
        f"with {_CONN_KEY} set to duckdb_aws the same task should succeed, got "
        f"{restored['RunState']!r} ({restored.get('ErrorMessage')!r})"
    )
    written = _keys_under(s3, bucket, "out/")
    assert written == ["out/control.csv", "out/override.csv"], (
        f"the restored run should have written out/override.csv beside the control's; got {written!r}"
    )


def _copy_dag(dag_id, bucket, marker):
    sql = f"COPY (SELECT '{marker}' AS marker) TO 's3://{bucket}/out/{marker}.csv' (FORMAT csv, HEADER true)"
    return (
        f"{dag_id}:\n"
        "  default_args:\n"
        "    retries: 0\n"
        "  schedule: null\n"
        "  tasks:\n"
        "    copy_to_s3:\n"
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
    name = ctx.unique_name("sim2real-xsvc-mwaas-ddb-").lower()[:63].rstrip("-")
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
    name = ctx.unique_name("sim2real-xsvc-mwaas-ddb-")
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
    name = ctx.unique_name("sim2real-xsvc-mwaas-ddb-")[:64]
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


def _delete_workflow(flows, arn, budget_s=120.0):
    _gone(lambda: flows.delete_workflow(WorkflowArn=arn), "ResourceNotFoundException")
    deadline = time.monotonic() + budget_s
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
    deadline = time.monotonic() + max(60.0, left - 200.0)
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
