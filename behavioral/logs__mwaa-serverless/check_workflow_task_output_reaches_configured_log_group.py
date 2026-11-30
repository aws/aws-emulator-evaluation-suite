"""workflow-task-output-reaches-configured-log-group."""
from __future__ import annotations

import json
import re
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "workflow-task-output-reaches-configured-log-group"
GROUP = "cross-service"
SERVICES = ["logs", "mwaa-serverless"]

_RUN_DONE = {"SUCCESS", "FAILED", "TIMEOUT", "STOPPED"}
# IdString in the service model: RunId, TaskInstanceId.
_ID = re.compile(r"[a-zA-Z0-9]+[a-zA-Z0-9.\-_]*")
# A CloudWatch Logs stream name: 1 to 512 characters, no colon or asterisk.
_STREAM = re.compile(r"[^:*]{1,512}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A workflow created with LoggingConfiguration.LogGroupName writes its task's stdout into that
    log group: the task instance's LogStream exists there and holds the line the task echoed.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/get-started-execution-role.html
    """
    logs = ctx.client("logs")
    flows = ctx.client("mwaa-serverless")

    group = ctx.unique_name("sim2real-xsvc-mwaas-logs-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))

    bucket = _make_bucket(ctx)
    marker = f"probe-line-{uuid.uuid4().hex[:16]}"
    dag_key = "flows/echo_marker.yaml"
    ctx.client("s3").put_object(Bucket=bucket, Key=dag_key, Body=_dag(marker).encode("utf-8"))

    role_arn = _make_role(ctx, bucket, group)

    name = ctx.unique_name("sim2real-xsvc-mwaas-")
    created = _with_role_retry(
        lambda: flows.create_workflow(
            Name=name,
            DefinitionS3Location={"Bucket": bucket, "ObjectKey": dag_key},
            RoleArn=role_arn,
            LoggingConfiguration={"LogGroupName": group},
            Tags={"sim2real": CHECK},
        ),
        "AccessDeniedException",
    )
    arn = created["WorkflowArn"]
    ctx.on_cleanup(lambda a=arn: _delete_workflow(flows, a))
    arn_shape = rf"arn:aws:airflow-serverless:{ctx.region}:{ctx.account}:workflow/{re.escape(name)}-[a-zA-Z0-9]{{10}}"
    assert re.fullmatch(arn_shape, arn), f"WorkflowArn {arn!r} does not match {arn_shape!r}"

    configured = flows.get_workflow(WorkflowArn=arn)["LoggingConfiguration"]["LogGroupName"]
    assert configured == group, f"GetWorkflow LogGroupName {configured!r}, expected {group!r}"

    run_id = _with_role_retry(lambda: flows.start_workflow_run(WorkflowArn=arn), "ValidationException")[
        "RunId"
    ]
    ctx.on_cleanup(lambda a=arn, r=run_id: _stop_run(flows, a, r))
    assert len(run_id) <= 255 and _ID.fullmatch(run_id), f"RunId {run_id!r} is not an IdString"

    detail = _wait_run(ctx, flows, arn, run_id)
    state = detail["RunState"]
    assert state == "SUCCESS", f"run ended {state!r}, expected 'SUCCESS': {detail.get('ErrorMessage')!r}"
    task_ids = detail["TaskInstances"]
    assert len(task_ids) == 1, f"expected one task instance for the one-task DAG, got {task_ids!r}"
    assert len(task_ids[0]) <= 255 and _ID.fullmatch(task_ids[0]), f"TaskInstanceId {task_ids[0]!r} is not an IdString"

    task = flows.get_task_instance(WorkflowArn=arn, RunId=run_id, TaskInstanceId=task_ids[0])
    stream = task.get("LogStream")
    assert isinstance(stream, str) and _STREAM.fullmatch(stream), f"LogStream {stream!r} is not a log stream name"

    found = _wait_marker(ctx, logs, group, stream, marker)
    assert found, f"no event in {group!r}/{stream!r} carried the echoed line {marker!r}"
    assert all(e["logStreamName"] == stream for e in found), (
        f"marker events came from streams {sorted({e['logStreamName'] for e in found})!r}, expected only {stream!r}"
    )
    listed = logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=stream)["logStreams"]
    assert [s["logStreamName"] for s in listed] == [stream], f"DescribeLogStreams lists {listed!r}, expected {stream!r}"


def _dag(marker):
    return (
        "echo_marker:\n"
        '  start_date: "2024-01-01"\n'
        "  schedule: null\n"
        "  tasks:\n"
        "    say_marker:\n"
        "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
        f'      bash_command: "echo {marker}"\n'
    )


def _make_bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-mwaas-dags-").lower()[:63].rstrip("-")
    params = {}
    # A LocationConstraint is refused for us-east-1, S3's default Region.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **params)

    def _drop():
        keys = [{"Key": o["Key"]} for o in s3.list_objects_v2(Bucket=name).get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _make_role(ctx, bucket, group):
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-mwaas-run-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "airflow-serverless.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                "Resource": [group_arn, f"{group_arn}:*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="run-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="run-access"), "NoSuchEntity")
    )
    return arn


def _with_role_retry(call, code):
    """A just-created role can be refused until IAM propagates it; retry that one code, bounded."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _wait_run(ctx, flows, arn, run_id):
    deadline = time.monotonic() + min(900.0, (ctx.time_left() or 900.0) - 120.0)
    while True:
        detail = flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["RunDetail"]
        if detail["RunState"] in _RUN_DONE:
            return detail
        assert time.monotonic() < deadline, f"run still {detail['RunState']!r} at the deadline"
        time.sleep(2)


def _wait_marker(ctx, logs, group, stream, marker):
    """Events in the group carrying the marker, polled until present or the bound is spent."""
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 180.0) - 60.0)
    while True:
        hits = []
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{marker}"'
        ):
            hits.extend(page["events"])
        if hits or time.monotonic() > deadline:
            return hits
        time.sleep(2)


def _stop_run(flows, arn, run_id):
    state = flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["RunDetail"]["RunState"]
    if state in _RUN_DONE:
        return
    try:
        flows.stop_workflow_run(WorkflowArn=arn, RunId=run_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["RunDetail"]["RunState"] not in _RUN_DONE:
        if time.monotonic() > deadline:
            raise AssertionError(f"run {run_id!r} not terminal 120 s after StopWorkflowRun")
        time.sleep(2)


def _delete_workflow(flows, arn):
    try:
        flows.delete_workflow(WorkflowArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 180
    while True:
        try:
            flows.get_workflow(WorkflowArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("workflow still readable 180 s after DeleteWorkflow")
        time.sleep(2)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
