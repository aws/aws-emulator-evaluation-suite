"""absent-key-lookups-call-get-secret-value-unless-pattern-excludes-them."""
from __future__ import annotations

import datetime
import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "absent-key-lookups-call-get-secret-value-unless-pattern-excludes-them"
GROUP = "cross-service"
SERVICES = ["cloudtrail", "mwaa-serverless", "secretsmanager"]

_FINAL = {"SUCCESS", "FAILED", "TIMEOUT", "STOPPED"}
_SM_CLASS = "airflow.providers.amazon.aws.secrets.secrets_manager.SecretsManagerBackend"


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With the Secrets Manager backend, each lookup of a key absent from Secrets Manager still calls
    GetSecretValue (refused ResourceNotFoundException) before the environment fallback, while a key the
    lookup pattern excludes is never requested.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/connections.html
    """
    flows = ctx.client("mwaa-serverless")
    trail = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    stem = ctx.unique_name("sim2real-xsvc-mwsm-miss-")
    bucket = _bucket(ctx, s3, stem)
    group = f"/sim2real/{stem}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_log_group(logs, g))

    dag_key = "dags/lookups.yaml"
    dag = (
        "lookup_dag:\n"
        '  start_date: "2024-01-01"\n'
        "  schedule: null\n"
        "  tasks:\n"
        "    early_lookups:\n"
        "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
        "      bash_command: 'test \"{{ var.value.skipped_key }}|{{ var.value.absent_key }}|{{ conn.absent_conn.host }}\" = \"env-skip|env-absent|api.example.com\"'\n"
        "    late_lookup:\n"
        "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
        "      bash_command: 'test \"{{ var.value.absent_late }}\" = \"env-late\"'\n"
        "      dependencies: [early_lookups]\n"
    )
    s3.put_object(Bucket=bucket, Key=dag_key, Body=dag.encode())
    role_arn = _role(ctx, iam, stem, bucket, group)

    kwargs = {
        "variables_prefix": f"{stem}/variables",
        "connections_prefix": f"{stem}/connections",
        "region_name": ctx.region,
        "variables_lookup_pattern": "^absent_",
    }
    arn = _create_workflow(
        ctx,
        flows,
        Name=stem,
        DefinitionS3Location={"Bucket": bucket, "ObjectKey": dag_key},
        RoleArn=role_arn,
        LoggingConfiguration={"LogGroupName": group},
        Environment={"Variables": {
            "AIRFLOW__WORKERS__SECRETS_BACKEND": _SM_CLASS,
            "AIRFLOW__WORKERS__SECRETS_BACKEND_KWARGS": json.dumps(kwargs),
            "AIRFLOW_VAR_SKIPPED_KEY": "env-skip",
            "AIRFLOW_VAR_ABSENT_KEY": "env-absent",
            "AIRFLOW_VAR_ABSENT_LATE": "env-late",
            "AIRFLOW_CONN_ABSENT_CONN": "http://api.example.com:8443/v1",
        }},
        Tags={"sim2real": CHECK},
    )

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    run_id = _start(flows, arn)
    ctx.on_cleanup(lambda a=arn, r=run_id: _stop(flows, a, r))
    detail = _wait_final(ctx, flows, arn, run_id)
    assert detail["RunState"] == "SUCCESS", (
        f"run ended {detail['RunState']!r} with {detail.get('ErrorMessage')!r}; expected SUCCESS once every "
        "lookup falls back to its environment value"
    )

    absent = {f"{stem}/variables/absent_key", f"{stem}/connections/absent_conn"}
    late = f"{stem}/variables/absent_late"
    skipped = f"{stem}/variables/skipped_key"
    calls = _role_calls_until(ctx, trail, role_arn, since, absent | {late})
    requested = set(calls)
    missing = (absent | {late}) - requested
    assert not missing, f"no GetSecretValue by the execution role for {sorted(missing)!r}; saw {sorted(requested)!r}"
    for secret_id in absent | {late}:
        codes = calls[secret_id]
        assert codes == {"ResourceNotFoundException"}, (
            f"GetSecretValue for absent {secret_id!r} answered {sorted(codes)!r}, expected only ResourceNotFoundException"
        )
    assert skipped not in requested, (
        f"the key the lookup pattern excludes was requested from Secrets Manager: {sorted(requested)!r}"
    )


def _role_calls_until(ctx, trail, role_arn, since, wanted):
    """GetSecretValue calls by the role since ``since``, as {secretId: {errorCode}}, read until ``wanted`` are in."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    limit = time.monotonic() + max(60.0, min(1200.0, left - 240.0))
    passes = 0
    while True:
        seen = {}
        pages = trail.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "GetSecretValue"}],
            StartTime=since,
        )
        for page in pages:
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                issuer = record.get("userIdentity", {}).get("sessionContext", {}).get("sessionIssuer", {}).get("arn")
                if issuer != role_arn:
                    continue
                secret_id = (record.get("requestParameters") or {}).get("secretId")
                seen.setdefault(secret_id, set()).add(record.get("errorCode"))
        if wanted <= set(seen) or time.monotonic() > limit:
            return seen
        # Events land minutes late and LookupEvents is rate limited, so the wait backs off from 2 s.
        time.sleep(min(30.0, 2.0 * 1.6 ** passes))
        passes += 1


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


def _role(ctx, iam, stem, bucket, group):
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
            {
                "Effect": "Allow",
                "Action": "secretsmanager:GetSecretValue",
                "Resource": f"arn:{part}:secretsmanager:{ctx.region}:{ctx.account}:secret:{stem}/*",
            },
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
