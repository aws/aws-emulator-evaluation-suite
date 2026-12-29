"""workflow-accepts-unresolvable-operator-class-and-fails-its-run."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "workflow-accepts-unresolvable-operator-class-and-fails-its-run"
GROUP = "data-plane"
SERVICES = ["mwaa-serverless", "s3"]

_FINAL_RUN_STATES = ("SUCCESS", "FAILED", "TIMEOUT", "STOPPED")
_DUCKDB_OPERATOR = "airflow.providers.duckdb.operators.duckdb.DuckDBExecuteQueryOperator"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Create and Update accept and store a definition whose operator class path resolves to nothing;
    its run then fails every task and writes nothing to S3, while a twin DuckDB-only workflow under
    the same role and bucket writes its object.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/custom-code-operators.html
    """
    s3 = ctx.client("s3")
    flows = ctx.client("mwaa-serverless")
    bucket = _own_bucket(ctx, s3)
    group = _own_log_group(ctx)
    role_arn = _execution_role(ctx, bucket, group)

    first = {"Bucket": bucket, "ObjectKey": "definitions/first.yaml"}
    second = {"Bucket": bucket, "ObjectKey": "definitions/second.yaml"}
    control = {"Bucket": bucket, "ObjectKey": "definitions/control.yaml"}
    s3.put_object(Body=_dag(bucket, "sim2real_absent_alpha.ops.AlphaOperator", "first").encode(), **_put(first))
    s3.put_object(Body=_dag(bucket, "sim2real_absent_beta.ops.BetaOperator", "second").encode(), **_put(second))
    s3.put_object(Body=_dag(bucket, None, "control").encode(), **_put(control))
    logging = {"LogGroupName": group}

    arn = _create_workflow(
        ctx, flows, Name=ctx.unique_name("sim2real-xsvc-mwaas-opr-"), DefinitionS3Location=first,
        RoleArn=role_arn, LoggingConfiguration=logging, Tags={"sim2real": CHECK},
    )
    created = flows.get_workflow(WorkflowArn=arn)
    assert created["DefinitionS3Location"] == first, (
        f"GetWorkflow should store the created definition location, got {created['DefinitionS3Location']!r}"
    )
    updated = flows.update_workflow(
        WorkflowArn=arn, DefinitionS3Location=second, RoleArn=role_arn, LoggingConfiguration=logging,
    )
    assert updated["WorkflowVersion"] != created["WorkflowVersion"], (
        f"UpdateWorkflow with an unresolvable operator should still mint a new version, got "
        f"{updated['WorkflowVersion']!r} after {created['WorkflowVersion']!r}"
    )
    stored = flows.get_workflow(WorkflowArn=arn)
    assert stored["DefinitionS3Location"] == second and stored["WorkflowVersion"] == updated["WorkflowVersion"], (
        f"GetWorkflow should store the updated definition location, got {stored['DefinitionS3Location']!r} "
        f"at version {stored['WorkflowVersion']!r}"
    )

    twin = _create_workflow(
        ctx, flows, Name=ctx.unique_name("sim2real-xsvc-mwaas-ctl-"), DefinitionS3Location=control,
        RoleArn=role_arn, LoggingConfiguration=logging, Tags={"sim2real": CHECK},
    )
    run_id = _start_run(flows, arn)
    twin_run = _start_run(flows, twin)
    twin_detail = _await_final(ctx, flows, twin, [twin_run])[twin_run]
    detail = _await_final(ctx, flows, arn, [run_id])[run_id]
    assert twin_detail["RunState"] == "SUCCESS", (
        f"the DuckDB-only twin should succeed with the same role and bucket, got "
        f"{twin_detail['RunState']!r} ({twin_detail.get('ErrorMessage')!r})"
    )
    assert detail["RunState"] == "FAILED", (
        f"a task whose operator class cannot be imported should fail the run, got {detail['RunState']!r}"
    )
    ran = flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["WorkflowVersion"]
    assert ran == updated["WorkflowVersion"], f"the run should use the updated version, got {ran!r}"

    states = {}
    for tid in detail["TaskInstances"]:
        task = flows.get_task_instance(WorkflowArn=arn, RunId=run_id, TaskInstanceId=tid)
        states.setdefault(task["TaskId"], set()).add(task["Status"])
    assert states == {"write_marker": {"FAILED"}, "missing_operator": {"FAILED"}}, (
        f"a definition naming an unresolvable operator should fail each of its tasks; got {states!r}"
    )
    written = _keys_under(s3, bucket, "out/")
    assert written == ["out/control.csv"], (
        f"only the twin should have written to S3, the failed run nothing; got {written!r}"
    )

def _put(location):
    return {"Bucket": location["Bucket"], "Key": location["ObjectKey"]}


def _dag(bucket, missing_class, marker):
    sql = f"COPY (SELECT '{marker}' AS marker) TO 's3://{bucket}/out/{marker}.csv' (FORMAT csv, HEADER true)"
    return (
        "sim2real_unresolved:\n"
        "  default_args:\n"
        "    retries: 0\n"
        "  schedule: null\n"
        "  tasks:\n"
        "    write_marker:\n"
        f"      operator: {_DUCKDB_OPERATOR}\n"
        f"      sql: {json.dumps(sql)}\n"
    ) + ("" if missing_class is None else (
        "    missing_operator:\n"
        f"      operator: {missing_class}\n"
        "      greeting: unused\n"
    ))


def _gone(fn, *codes):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _own_bucket(ctx, s3):
    """A private, versioned bucket that holds the definitions and the task output."""
    name = ctx.unique_name("sim2real-xsvc-mwaas-opr-").lower()[:63].rstrip("-")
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
    name = ctx.unique_name("sim2real-xsvc-mwaas-opr-")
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
    name = ctx.unique_name("sim2real-xsvc-mwaas-opr-")[:64]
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
