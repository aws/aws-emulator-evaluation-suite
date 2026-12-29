"""updated-backend-secret-reaches-next-run-without-workflow-update."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "updated-backend-secret-reaches-next-run-without-workflow-update"
GROUP = "cross-service"
SERVICES = ["mwaa-serverless", "secretsmanager"]

_FINAL = {"SUCCESS", "FAILED", "TIMEOUT", "STOPPED"}
_SM_CLASS = "airflow.providers.amazon.aws.secrets.secrets_manager.SecretsManagerBackend"
_TASK_MODULE = """import boto3

try:
    from airflow.sdk import Variable
except ImportError:
    from airflow.models import Variable


def copy_tag(target, region):
    value = Variable.get("release_tag")
    boto3.client("secretsmanager", region_name=region).put_secret_value(SecretId=target, SecretString=value)
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A task reads its backend variable from Secrets Manager at each lookup: after PutSecretValue the
    next run of the same, unchanged workflow version sees the new value, the run before saw the old.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/connections.html
    """
    flows = ctx.client("mwaa-serverless")
    sm = ctx.client("secretsmanager")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    stem = ctx.unique_name("sim2real-xsvc-mwsm-rot-")
    first = f"first-{uuid.uuid4().hex}"
    second = f"second-{uuid.uuid4().hex}"
    bucket = _bucket(ctx, s3, stem)
    group = f"/sim2real/{stem}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_log_group(logs, g))

    tag_name = f"{stem}/variables/release_tag"
    tag_arn = _secret(ctx, sm, tag_name, first)
    sink_name = f"{stem}/observed"
    sink_arn = _secret(ctx, sm, sink_name, "unset")

    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("observe_tag.py", _TASK_MODULE)
    s3.put_object(Bucket=bucket, Key="code/observe.zip", Body=package.getvalue())
    dag_key = "dags/copy_tag.yaml"
    dag = (
        "copy_tag_dag:\n"
        '  start_date: "2024-01-01"\n'
        "  schedule: null\n"
        "  tasks:\n"
        "    copy_tag:\n"
        "      operator: airflow.providers.standard.operators.python.PythonOperator\n"
        "      python_callable: observe_tag.copy_tag\n"
        "      op_kwargs:\n"
        f'        target: "{sink_name}"\n'
        f'        region: "{ctx.region}"\n'
    )
    s3.put_object(Bucket=bucket, Key=dag_key, Body=dag.encode())
    role_arn = _role(ctx, iam, stem, bucket, group, tag_arn, sink_arn)

    arn = _create_workflow(
        ctx,
        flows,
        Name=stem,
        DefinitionS3Location={"Bucket": bucket, "ObjectKey": dag_key},
        Code={"S3Location": {"Bucket": bucket, "ObjectKey": "code/observe.zip"}},
        RoleArn=role_arn,
        LoggingConfiguration={"LogGroupName": group},
        Environment={"Variables": {
            "AIRFLOW__WORKERS__SECRETS_BACKEND": _SM_CLASS,
            "AIRFLOW__WORKERS__SECRETS_BACKEND_KWARGS": json.dumps(
                {"variables_prefix": f"{stem}/variables", "connections_prefix": f"{stem}/connections", "region_name": ctx.region}
            ),
        }},
        Tags={"sim2real": CHECK},
    )
    version = flows.get_workflow(WorkflowArn=arn)["WorkflowVersion"]
    assert re.fullmatch(r"[a-z0-9]{32}", version), f"WorkflowVersion {version!r} is not 32 lowercase alphanumerics"

    _run_to_success(ctx, flows, arn, "first")
    seen = _sink_until(ctx, sm, sink_name, first)
    assert seen == first, f"after the first run the task copied {seen!r}, expected the stored value {first!r}"

    sm.put_secret_value(SecretId=tag_name, SecretString=second)
    _run_to_success(ctx, flows, arn, "second")
    seen = _sink_until(ctx, sm, sink_name, second)
    assert seen == second, f"after PutSecretValue the next run copied {seen!r}, expected the new value {second!r}"

    now = flows.get_workflow(WorkflowArn=arn)["WorkflowVersion"]
    assert now == version, f"WorkflowVersion moved from {version!r} to {now!r} with no UpdateWorkflow"
    versions = flows.list_workflow_versions(WorkflowArn=arn)["WorkflowVersions"]
    assert [v["WorkflowVersion"] for v in versions] == [version], f"ListWorkflowVersions shows {versions!r}"


def _secret(ctx, sm, name, value):
    made = sm.create_secret(Name=name, SecretString=value, Tags=[{"Key": "sim2real", "Value": CHECK}])["ARN"]
    ctx.on_cleanup(_unless_missing(
        lambda n=name: sm.delete_secret(SecretId=n, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:{re.escape(name)}-[A-Za-z0-9]{{6}}", made
    ), f"secret ARN {made!r} does not name {name!r} in this account and Region"
    return made


def _run_to_success(ctx, flows, arn, label):
    run_id = _start(flows, arn)
    ctx.on_cleanup(lambda a=arn, r=run_id: _stop(flows, a, r))
    detail = _wait_final(ctx, flows, arn, run_id)
    assert detail["RunState"] == "SUCCESS", (
        f"{label} run ended {detail['RunState']!r} with {detail.get('ErrorMessage')!r}, expected SUCCESS"
    )


def _sink_until(ctx, sm, name, wanted):
    """The copied value, read until it equals ``wanted`` or a short bound passes."""
    limit = time.monotonic() + min(60.0, max(5.0, (ctx.time_left() or 60.0) - 60.0))
    while True:
        value = sm.get_secret_value(SecretId=name)["SecretString"]
        if value == wanted or time.monotonic() > limit:
            return value
        time.sleep(2)


def _unless_missing(undo, *codes):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _bucket(ctx, s3, stem):
    name = stem.lower()[:63].rstrip("-")
    extra = {}
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)

    def empty_and_delete():
        listed = s3.list_objects_v2(Bucket=name).get("Contents", [])
        if listed:
            bad = s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}).get("Errors")
            if bad:
                raise RuntimeError(f"{len(bad)} object(s) survived DeleteObjects: {bad[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_unless_missing(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, stem, bucket, group, tag_arn, sink_arn):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "airflow-serverless.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_name = stem[:64]
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    part = role_arn.split(":")[1]
    group_arn = f"arn:{part}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": f"arn:{part}:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:{part}:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"], "Resource": [group_arn, f"{group_arn}:*"]},
            {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": tag_arn},
            {"Effect": "Allow", "Action": "secretsmanager:PutSecretValue", "Resource": sink_arn},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="task-reads", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_unless_missing(lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="task-reads"), "NoSuchEntity"))
    return role_arn


def _create_workflow(ctx, flows, **request):
    """CreateWorkflow, retried while a new role is still refused; the delete waits until it is gone."""
    for attempt in range(8):
        try:
            arn = flows.create_workflow(**request)["WorkflowArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda a=arn: _delete_workflow(flows, a))
    name = request["Name"]
    pattern = rf"arn:aws[a-z-]*:airflow-serverless:{re.escape(ctx.region)}:{ctx.account}:workflow/{re.escape(name)}-[a-zA-Z0-9]{{10}}"
    assert re.fullmatch(pattern, arn), f"WorkflowArn {arn!r} does not match {pattern!r}"
    return arn


def _delete_workflow(flows, arn):
    try:
        flows.delete_workflow(WorkflowArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    limit = time.monotonic() + 240
    while True:
        try:
            flows.get_workflow(WorkflowArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError("workflow still readable 240 s after DeleteWorkflow")
        time.sleep(2)


def _start(flows, arn):
    """StartWorkflowRun, retried while the new role's trust has not reached the service yet."""
    for attempt in range(8):
        try:
            run_id = flows.start_workflow_run(WorkflowArn=arn)["RunId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    return run_id


def _wait_final(ctx, flows, arn, run_id):
    assert re.fullmatch(r"[a-zA-Z0-9]+[a-zA-Z0-9.\-_]*", run_id) and len(run_id) <= 255, f"RunId {run_id!r} is not an IdString"
    left = ctx.time_left()
    left = 900.0 if left is None else left
    limit = time.monotonic() + max(30.0, min(900.0, left - 150.0))
    while True:
        detail = flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["RunDetail"]
        if detail["RunState"] in _FINAL:
            return detail
        assert time.monotonic() < limit, f"run still {detail['RunState']!r} at the deadline"
        time.sleep(2)


def _stop(flows, arn, run_id):
    if flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["RunDetail"]["RunState"] in _FINAL:
        return
    _unless_missing(lambda: flows.stop_workflow_run(WorkflowArn=arn, RunId=run_id), "ResourceNotFoundException")()
    limit = time.monotonic() + 180
    while flows.get_workflow_run(WorkflowArn=arn, RunId=run_id)["RunDetail"]["RunState"] not in _FINAL:
        if time.monotonic() > limit:
            raise AssertionError(f"run {run_id!r} not finished 180 s after StopWorkflowRun")
        time.sleep(2)


def _drop_log_group(logs, name):
    """Delete the group until three reads in a row find it gone; a late task flush can recreate it."""
    limit = time.monotonic() + 90
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _unless_missing(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > limit:
                raise AssertionError(f"log group {name!r} kept reappearing for 90 s")
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
