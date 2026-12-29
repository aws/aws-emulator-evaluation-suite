"""start-workflow-run-run-ids-identify-each-runs-s3-output."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-workflow-run-run-ids-identify-each-runs-s3-output"
GROUP = "data-plane"
SERVICES = ["mwaa-serverless", "s3"]

_FINAL_RUN_STATES = ("SUCCESS", "FAILED", "TIMEOUT", "STOPPED")
_DUCKDB_OPERATOR = "airflow.providers.duckdb.operators.duckdb.DuckDBExecuteQueryOperator"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each StartWorkflowRun returns its own RunId, which GetWorkflowRun, ListWorkflowRuns and
    GetTaskInstance resolve to that run, and the S3 object that appears while a run executes is its own.

    Reference: https://docs.aws.amazon.com/mwaa-serverless/latest/APIReference/API_StartWorkflowRun.html
    """
    s3 = ctx.client("s3")
    flows = ctx.client("mwaa-serverless")
    bucket = _own_bucket(ctx, s3)
    group = _own_log_group(ctx)
    role_arn = _execution_role(ctx, bucket, group)

    key = "definitions/per_run.yaml"
    s3.put_object(Bucket=bucket, Key=key, Body=_per_run_dag(bucket).encode())
    arn = _create_workflow(
        ctx, flows, Name=ctx.unique_name("sim2real-xsvc-mwaas-rid-"),
        DefinitionS3Location={"Bucket": bucket, "ObjectKey": key}, RoleArn=role_arn,
        LoggingConfiguration={"LogGroupName": group}, Tags={"sim2real": CHECK},
    )

    run_ids, outputs, finals, seen_keys = [], {}, {}, []
    for _ in range(2):
        rid = _start_run(flows, arn)
        assert rid not in run_ids, "a second StartWorkflowRun returned the RunId of the first run"
        run_ids.append(rid)
        finals[rid] = _await_final(ctx, flows, arn, [rid])[rid]
        assert finals[rid]["RunState"] == "SUCCESS", (
            f"run {len(run_ids) - 1} should succeed, got {finals[rid]['RunState']!r} "
            f"({finals[rid].get('ErrorMessage')!r})"
        )
        keys = _keys_under(s3, bucket, "runs/")
        added = [k for k in keys if k not in seen_keys]
        assert len(keys) == len(seen_keys) + 1 and len(added) == 1, (
            f"run {len(run_ids) - 1}'s single task should add exactly one object while it ran; "
            f"before {seen_keys!r}, after {keys!r}"
        )
        outputs[rid], seen_keys = added[0], keys

    for rid in run_ids:
        named = flows.get_workflow_run(WorkflowArn=arn, RunId=rid)
        assert named["RunId"] == rid and named["WorkflowArn"] == arn, (
            f"GetWorkflowRun should describe the run it was asked for, got RunId match "
            f"{named['RunId'] == rid} and WorkflowArn match {named['WorkflowArn'] == arn}"
        )

    listed = set()
    for page in flows.get_paginator("list_workflow_runs").paginate(WorkflowArn=arn):
        listed.update(r["RunId"] for r in page["WorkflowRuns"])
    assert listed == set(run_ids), (
        f"ListWorkflowRuns should list exactly the two runs started, got {len(listed)} RunId(s), "
        f"{len(listed & set(run_ids))} of them started here"
    )

    for rid in run_ids:
        tasks = [flows.get_task_instance(WorkflowArn=arn, RunId=rid, TaskInstanceId=t)
                 for t in finals[rid]["TaskInstances"]]
        seen = {(t["RunId"], t["TaskId"], t["Status"]) for t in tasks}
        assert seen == {(rid, "write_run_marker", "SUCCESS")}, (
            f"run {run_ids.index(rid)}'s task instances should belong to that run and succeed, got "
            f"{sorted((t[0] == rid, t[1], t[2]) for t in seen)!r}"
        )
        found = outputs[rid]
        body = s3.get_object(Bucket=bucket, Key=found)["Body"].read().decode().split()
        assert body == ["token", found[len("runs/"):-len(".csv")]], (
            f"run {run_ids.index(rid)}'s object {found!r} should hold the token it is named by, got {body!r}"
        )
    assert outputs[run_ids[0]] != outputs[run_ids[1]], "both runs should write distinct objects"

def _per_run_dag(bucket):
    sql = (
        "{% set token = macros.uuid.uuid4() | string %}"
        "COPY (SELECT '{{ token }}' AS token) "
        f"TO 's3://{bucket}/runs/{{{{ token }}}}.csv' (FORMAT csv, HEADER true)"
    )
    return (
        "sim2real_per_run:\n"
        "  default_args:\n"
        "    retries: 0\n"
        "  schedule: null\n"
        "  tasks:\n"
        "    write_run_marker:\n"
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
    name = ctx.unique_name("sim2real-xsvc-mwaas-rid-").lower()[:63].rstrip("-")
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
    name = ctx.unique_name("sim2real-xsvc-mwaas-rid-")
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
    name = ctx.unique_name("sim2real-xsvc-mwaas-rid-")[:64]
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
