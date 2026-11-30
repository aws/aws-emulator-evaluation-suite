"""update-workflow-moves-task-logs-to-new-log-group."""
from __future__ import annotations

import json
import re
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "update-workflow-moves-task-logs-to-new-log-group"
GROUP = "cross-service"
SERVICES = ["logs", "mwaa-serverless"]

_FINISHED = {"SUCCESS", "FAILED", "TIMEOUT", "STOPPED"}
# IdString in the service model: RunId, TaskInstanceId.
_ID = re.compile(r"[a-zA-Z0-9]+[a-zA-Z0-9.\-_]*")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After UpdateWorkflow repoints LoggingConfiguration to a second log group, the next run's task
    output lands in that group and none of it reaches the group the workflow was created with.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/get-started-execution-role.html
    """
    logs = ctx.client("logs")
    flows = ctx.client("mwaa-serverless")

    first = ctx.unique_name("sim2real-xsvc-mwaas-before-")
    second = ctx.unique_name("sim2real-xsvc-mwaas-after-")
    for group in (first, second):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda g=group: _drop_group(logs, g))

    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    token = f"relocated-{uuid.uuid4().hex[:14]}"
    s3.put_object(Bucket=bucket, Key="v1.yaml", Body=_definition("echo initial").encode("utf-8"))
    s3.put_object(Bucket=bucket, Key="v2.yaml", Body=_definition(f"echo {token}").encode("utf-8"))
    role_arn = _role(ctx, bucket, (first, second))

    flow_name = ctx.unique_name("sim2real-xsvc-mwaas-move-")
    arn = _retry_on(
        "AccessDeniedException",
        lambda: flows.create_workflow(
            Name=flow_name,
            DefinitionS3Location={"Bucket": bucket, "ObjectKey": "v1.yaml"},
            RoleArn=role_arn,
            LoggingConfiguration={"LogGroupName": first},
            Tags={"sim2real": CHECK},
        ),
    )["WorkflowArn"]
    ctx.on_cleanup(lambda a=arn: _remove_workflow(flows, a))
    arn_shape = rf"arn:aws:airflow-serverless:{ctx.region}:{ctx.account}:workflow/{re.escape(flow_name)}-[a-zA-Z0-9]{{10}}"
    assert re.fullmatch(arn_shape, arn), f"WorkflowArn {arn!r} does not match {arn_shape!r}"

    flows.update_workflow(
        WorkflowArn=arn,
        DefinitionS3Location={"Bucket": bucket, "ObjectKey": "v2.yaml"},
        RoleArn=role_arn,
        LoggingConfiguration={"LogGroupName": second},
    )
    now = flows.get_workflow(WorkflowArn=arn)["LoggingConfiguration"]["LogGroupName"]
    assert now == second, f"GetWorkflow after UpdateWorkflow names {now!r}, expected {second!r}"

    run_id = _retry_on("ValidationException", lambda: flows.start_workflow_run(WorkflowArn=arn))["RunId"]
    ctx.on_cleanup(lambda a=arn, r=run_id: _halt(flows, a, r))
    assert len(run_id) <= 255 and _ID.fullmatch(run_id), f"RunId {run_id!r} is not an IdString"
    outcome = _until_finished(ctx, flows, arn, run_id)
    assert outcome["RunState"] == "SUCCESS", (
        f"run ended {outcome['RunState']!r}, expected 'SUCCESS': {outcome.get('ErrorMessage')!r}"
    )

    landed = _poll_token(ctx, logs, second, token)
    assert landed, f"the run's echoed line {token!r} never reached the updated log group"
    task_ids = outcome["TaskInstances"]
    assert len(task_ids) == 1, f"expected one task instance for the one-task definition, got {task_ids!r}"
    assert len(task_ids[0]) <= 255 and _ID.fullmatch(task_ids[0]), f"TaskInstanceId {task_ids[0]!r} is not an IdString"
    stream = flows.get_task_instance(WorkflowArn=arn, RunId=run_id, TaskInstanceId=task_ids[0])["LogStream"]
    assert {e["logStreamName"] for e in landed} == {stream}, f"echoed line came from {landed!r}, expected {stream!r}"

    # The replaced group was never configured for any run, so it must hold no stream at all; read it
    # over a fixed window, not one derived from the delivery just measured.
    window_end = time.monotonic() + 30.0
    while True:
        held = logs.describe_log_streams(logGroupName=first)["logStreams"]
        stray = _matches(logs, first, token)
        assert held == [] and stray == [], f"the replaced log group holds streams {held!r} and events {stray[:2]!r}"
        if time.monotonic() >= window_end:
            break
        time.sleep(2)


def _definition(command):
    return (
        "relocate_logs:\n"
        '  start_date: "2024-01-01"\n'
        "  schedule: null\n"
        "  tasks:\n"
        "    emit:\n"
        "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
        f'      bash_command: "{command}"\n'
    )


def _matches(logs, group, token):
    events = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group, filterPattern=f'"{token}"'):
        events.extend(page["events"])
    return events


def _poll_token(ctx, logs, group, token):
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 180.0) - 90.0)
    while True:
        found = _matches(logs, group, token)
        if found or time.monotonic() > deadline:
            return found
        time.sleep(2)


def _until_finished(ctx, flows, arn, run_id):
    deadline = time.monotonic() + min(900.0, (ctx.time_left() or 900.0) - 150.0)
    while True:
        detail = flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["RunDetail"]
        if detail["RunState"] in _FINISHED:
            return detail
        assert time.monotonic() < deadline, f"run still {detail['RunState']!r} at its deadline"
        time.sleep(2)


def _retry_on(code, call):
    """A role created moments ago is refused under ``code`` until IAM propagates it; bounded."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-mwaas-def-").lower()[:63].rstrip("-")
    extra = {}
    # S3 refuses an explicit LocationConstraint in us-east-1.
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)

    def _empty_and_delete():
        listed = s3.list_objects_v2(Bucket=name).get("Contents", [])
        if listed:
            bad = s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}).get("Errors")
            if bad:
                raise RuntimeError(f"objects left in the bucket: {bad[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_guard(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, bucket, groups):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-mwaas-mv-")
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    resources = []
    for g in groups:
        base = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{g}"
        resources += [base, f"{base}:*"]
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": resources},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="flow-access", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_guard(lambda: iam.delete_role_policy(RoleName=name, PolicyName="flow-access"), "NoSuchEntity"))
    return arn


def _halt(flows, arn, run_id):
    if flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["RunDetail"]["RunState"] in _FINISHED:
        return
    _guard(lambda: flows.stop_workflow_run(WorkflowArn=arn, RunId=run_id), "ResourceNotFoundException")()
    limit = time.monotonic() + 120
    while flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["RunDetail"]["RunState"] not in _FINISHED:
        if time.monotonic() > limit:
            raise AssertionError("run did not finish within 120 s of StopWorkflowRun")
        time.sleep(2)


def _remove_workflow(flows, arn):
    try:
        flows.delete_workflow(WorkflowArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    limit = time.monotonic() + 180
    while True:
        try:
            flows.get_workflow(WorkflowArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError("workflow still readable 180 s after DeleteWorkflow")
        time.sleep(2)


def _guard(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_group(logs, name, *, reads=3, budget_s=60.0):
    """Delete the group until several reads in a row find it gone; raise if it keeps returning."""
    limit = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        present = any(g["logGroupName"] == name for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"])
        if present:
            clean = 0
            _guard(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > limit:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
