"""secrets-backend-variables-count-toward-fifty-variable-limit-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "secrets-backend-variables-count-toward-fifty-variable-limit-rejected"
GROUP = "cross-service"
SERVICES = ["mwaa-serverless", "secretsmanager"]

_FINAL = {"SUCCESS", "FAILED", "TIMEOUT", "STOPPED"}
_SM_CLASS = "airflow.providers.amazon.aws.secrets.secrets_manager.SecretsManagerBackend"
_CAP = 50


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The two secrets backend variables count toward the 50-variable Environment limit: 48 own
    variables beside them are accepted and the backend serves, 49 are refused with ValidationException.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/connections.html
    """
    flows = ctx.client("mwaa-serverless")
    sm = ctx.client("secretsmanager")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    stem = ctx.unique_name("sim2real-xsvc-mwsm-cap-")
    stored = f"cap-{uuid.uuid4().hex}"
    bucket = _bucket(ctx, s3, stem)
    group = f"/sim2real/{stem}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_log_group(logs, g))

    secret_name = f"{stem}/variables/batch_label"
    secret_arn = sm.create_secret(Name=secret_name, SecretString=stored, Tags=[{"Key": "sim2real", "Value": CHECK}])["ARN"]
    ctx.on_cleanup(_unless_missing(
        lambda n=secret_name: sm.delete_secret(SecretId=n, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    digest = hashlib.sha256(stored.encode()).hexdigest()
    dag_key = "dags/label.yaml"
    dag = (
        "label_check:\n"
        '  start_date: "2024-01-01"\n'
        "  schedule: null\n"
        "  tasks:\n"
        "    match_label:\n"
        "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
        f"      bash_command: 'test \"$(printf %s \"{{{{ var.value.batch_label }}}}\" | sha256sum | cut -c1-64)\" = \"{digest}\"'\n"
    )
    s3.put_object(Bucket=bucket, Key=dag_key, Body=dag.encode())
    role_arn = _role(ctx, iam, stem, bucket, group, secret_arn)

    backend = {
        "AIRFLOW__WORKERS__SECRETS_BACKEND": _SM_CLASS,
        "AIRFLOW__WORKERS__SECRETS_BACKEND_KWARGS": json.dumps(
            {"variables_prefix": f"{stem}/variables", "connections_prefix": f"{stem}/connections", "region_name": ctx.region}
        ),
    }
    at_cap = {**backend, **{f"FILL_{i:02d}": f"v{i}" for i in range(_CAP - len(backend))}}
    over_cap = {**at_cap, "FILL_EXTRA": "v-extra"}
    assert len(at_cap) == _CAP and len(over_cap) == _CAP + 1, "variable maps were built with the wrong sizes"
    base = {
        "DefinitionS3Location": {"Bucket": bucket, "ObjectKey": dag_key},
        "RoleArn": role_arn,
        "LoggingConfiguration": {"LogGroupName": group},
        "Tags": {"sim2real": CHECK},
    }

    control = _create_workflow(ctx, flows, Name=f"{stem}-a", Environment={"Variables": at_cap}, **base)
    stored_vars = flows.get_workflow(WorkflowArn=control)["Environment"]["Variables"]
    assert stored_vars == at_cap, f"GetWorkflow holds {len(stored_vars)} variables, expected the {_CAP} sent"

    code, message = _refusal(ctx, flows, Name=f"{stem}-b", Environment={"Variables": over_cap}, **base)
    lead = "1 validation error detected: Value '{"
    tail = (
        "}' at 'environment.variables' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_CAP}"
    )
    assert code == "ValidationException", f"refusal code {code!r}, expected ValidationException: {message!r}"
    assert message.startswith(lead) and message.endswith(tail), f"refusal message {message!r}"
    # The service echoes the map in its own order: compare the entries, not their sequence.
    echoed = message[len(lead):-len(tail)]
    entries = [f"{k}={v}" for k, v in over_cap.items()]
    assert all(e in echoed for e in entries), f"echoed map {echoed!r} lacks a sent entry"
    assert len(echoed) == sum(map(len, entries)) + 2 * (len(entries) - 1), (
        f"echoed map {echoed!r} is not exactly the {len(entries)} entries sent"
    )
    assert _listed_names(ctx, flows, stem) == {f"{stem}-a"}, "the refused workflow appears in ListWorkflows"

    run_id = _start(flows, control)
    ctx.on_cleanup(lambda a=control, r=run_id: _stop(flows, a, r))
    detail = _wait_final(ctx, flows, control, run_id)
    assert detail["RunState"] == "SUCCESS", (
        f"control run ended {detail['RunState']!r} with {detail.get('ErrorMessage')!r}; expected SUCCESS from a task "
        "that succeeds only when the backend returns the stored secret"
    )


def _refusal(ctx, flows, **request):
    """The (code, message) CreateWorkflow is refused with; an accepted request is deleted, then raises."""
    try:
        made = flows.create_workflow(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda a=made["WorkflowArn"]: _delete_workflow(flows, a))
    raise AssertionError(f"CreateWorkflow past the variable limit was accepted: {made.get('WorkflowArn')!r}")


def _listed_names(ctx, flows, stem):
    names, token = set(), None
    while (ctx.time_left() or 900.0) > 60:
        page = flows.list_workflows(**({"NextToken": token} if token else {}))
        names |= {w["Name"] for w in page.get("Workflows", []) if w["Name"].startswith(stem)}
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError("ListWorkflows paging did not finish within the budget")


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


def _role(ctx, iam, stem, bucket, group, secret_arn):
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
            {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn},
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
