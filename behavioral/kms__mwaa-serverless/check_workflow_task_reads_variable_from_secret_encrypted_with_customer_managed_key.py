"""workflow-task-reads-variable-from-secret-encrypted-with-customer-managed-key."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "workflow-task-reads-variable-from-secret-encrypted-with-customer-managed-key"
GROUP = "encryption"
SERVICES = ["kms", "mwaa-serverless"]

_DAG = (
    "kms_probe:\n"
    '  start_date: "2024-01-01"\n'
    "  schedule: null\n"
    "  tasks:\n"
    "    say:\n"
    "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
    '      bash_command: "echo kms-probe"\n'
)
_DAG_KEY = "dags/kms_probe.yaml"


def _key_policy(ctx, logs_statement=True):
    """The account administers the key; with ``logs_statement`` CloudWatch Logs may use it too."""
    statements = [
        {"Sid": "AccountAdministers", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
    ]
    if logs_statement:
        statements.append({
            "Sid": "LogsEncrypt", "Effect": "Allow",
            "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
            "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                       "kms:GenerateDataKey*", "kms:Describe*"],
            "Resource": "*",
            "Condition": {"ArnLike": {
                "kms:EncryptionContext:aws:logs:arn":
                    f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*"}},
        })
    return {"Version": "2012-10-17", "Statement": statements}


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap, left - 60.0))


def _schedule_key_deletion(kms, key_id):
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _new_key(ctx, kms, logs_statement=True):
    key = kms.create_key(
        Description="sim2real workflow encryption key",
        Policy=json.dumps(_key_policy(ctx, logs_statement)),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        key["Arn"],
    ) and key["Arn"].endswith("/" + key["KeyId"]), (
        f"CreateKey Arn {key['Arn']!r} is not this Region's and account's ARN for the new key"
    )
    return key["Arn"]


def _empty_bucket_and_delete(s3, bucket):
    listing = s3.list_object_versions(Bucket=bucket)
    doomed = [
        {"Key": v["Key"], "VersionId": v["VersionId"]}
        for v in listing.get("Versions", []) + listing.get("DeleteMarkers", [])
    ]
    if doomed:
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
        if errors:
            raise RuntimeError(f"objects left in the definition bucket: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _definition_bucket(ctx, s3, tag):
    bucket = ctx.unique_name(f"sim2real-xsvc-{tag}-").lower()[:63].rstrip("-")
    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_and_delete(s3, b), "NoSuchBucket"))
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_object(Bucket=bucket, Key=_DAG_KEY, Body=_DAG.encode())
    return bucket


def _role(ctx, iam, tag, trust_principal, policy):
    name = ctx.unique_name(f"sim2real-xsvc-{tag}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="access", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="access"), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole Arn {arn!r} is not this account's ARN for the role name sent"
    )
    return name, arn


def _delete_workflow_and_wait(mwaa, arn, budget_s):
    try:
        mwaa.delete_workflow(WorkflowArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            mwaa.get_workflow(WorkflowArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow still readable {budget_s:.0f}s after DeleteWorkflow")
        time.sleep(2)


def _create_workflow(ctx, mwaa, request, retry_code="AccessDeniedException"):
    """CreateWorkflow, retrying ``retry_code`` a bounded number of times while IAM propagates."""
    for attempt in range(8):
        try:
            arn = mwaa.create_workflow(**request)["WorkflowArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda a=arn: _delete_workflow_and_wait(mwaa, a, _budget(ctx, 240)))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:airflow-serverless:{re.escape(ctx.region)}:{ctx.account}"
        rf":workflow/{re.escape(request['Name'])}-[a-zA-Z0-9]{{10}}",
        arn,
    ), f"CreateWorkflow WorkflowArn {arn!r} is not a workflow ARN for the name sent"
    return arn


_TERMINAL = {"SUCCESS", "FAILED", "TIMEOUT", "STOPPED"}


def _delete_secret_and_wait(sm, secret_arn, budget_s):
    sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sm.describe_secret(SecretId=secret_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"secret still described {budget_s:.0f}s after its deletion")
        time.sleep(2)


def _run_settled(mwaa, workflow_arn, run_id, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        detail = mwaa.get_workflow_run(WorkflowArn=workflow_arn, RunId=run_id)["RunDetail"]
        if detail["RunState"] in _TERMINAL:
            return detail
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {detail['RunState']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _start_run(mwaa, workflow_arn):
    """StartWorkflowRun, retried while the new execution role cannot yet be assumed."""
    for attempt in range(8):
        try:
            return mwaa.start_workflow_run(WorkflowArn=workflow_arn)["RunId"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "ValidationException"
                           and "could not be assumed" in err.get("Message", ""))
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _reap_workflow_log_groups(logs, name_prefix, budget_s):
    """Delete the log groups the service made for workflows under ``name_prefix``.

    The service creates one per CreateWorkflow attempt and DeleteWorkflow leaves it behind.
    """
    group_prefix = f"/aws/mwaa-serverless/{name_prefix}"
    deadline = time.monotonic() + budget_s
    clean_reads = 0
    while clean_reads < 3:
        names, token = [], None
        while True:
            page = logs.describe_log_groups(
                logGroupNamePrefix=group_prefix, **({"nextToken": token} if token else {}))
            names += [g["logGroupName"] for g in page["logGroups"]]
            token = page.get("nextToken")
            if not token:
                break
        clean_reads = 0 if names else clean_reads + 1
        for name in names:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if clean_reads < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {group_prefix!r} kept reappearing")
            time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A workflow task reads an Airflow variable from a Secrets Manager secret encrypted with a
    customer managed key once the execution role may decrypt with that key: the run succeeds only
    when the templated value equals the one the secret holds.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/connections.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sm = ctx.client("secretsmanager")
    mwaa = ctx.client("mwaa-serverless")
    logs = ctx.client("logs")

    key_arn = _new_key(ctx, kms, logs_statement=False)
    prefix = ctx.unique_name("sim2real-xsvc-kmsvar-")
    ctx.on_cleanup(lambda p=prefix: _reap_workflow_log_groups(logs, p, _budget(ctx, 120)))
    expected = "v" + prefix.rsplit("-", 1)[-1]
    secret_arn = sm.create_secret(
        Name=f"{prefix}/variables/probe",
        SecretString=expected,
        KmsKeyId=key_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(_teardown(
        lambda a=secret_arn: _delete_secret_and_wait(sm, a, _budget(ctx, 120)),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}"
        rf":secret:{re.escape(prefix)}/variables/probe-[a-zA-Z0-9]{{6}}",
        secret_arn,
    ), f"CreateSecret ARN {secret_arn!r} is not a secret ARN for the name sent"
    assert sm.describe_secret(SecretId=secret_arn)["KmsKeyId"] == key_arn, (
        "the secret does not report the customer managed key it was created with"
    )

    dag = (
        "secret_variable_probe:\n"
        '  start_date: "2024-01-01"\n'
        "  schedule: null\n"
        "  tasks:\n"
        "    compare:\n"
        "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
        f"      bash_command: '[ \"{{{{ var.value.probe }}}}\" = \"{expected}\" ]'\n"
    )
    bucket = _definition_bucket(ctx, s3, "kmsvar")
    s3.put_object(Bucket=bucket, Key="dags/secret_variable_probe.yaml", Body=dag.encode())
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn},
        {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn},
    ]}
    role_arn = _role(ctx, iam, "kmsvar-exec",
                     {"Service": "airflow-serverless.amazonaws.com"}, policy)[1]
    backend_kwargs = {
        "connections_prefix": f"{prefix}/connections",
        "variables_prefix": f"{prefix}/variables",
        "region_name": ctx.region,
    }
    workflow_arn = _create_workflow(ctx, mwaa, {
        "Name": prefix,
        "DefinitionS3Location": {"Bucket": bucket, "ObjectKey": "dags/secret_variable_probe.yaml"},
        "RoleArn": role_arn,
        "Environment": {"Variables": {
            "AIRFLOW__WORKERS__SECRETS_BACKEND":
                "airflow.providers.amazon.aws.secrets.secrets_manager.SecretsManagerBackend",
            "AIRFLOW__WORKERS__SECRETS_BACKEND_KWARGS": json.dumps(backend_kwargs),
        }},
        "Tags": {"sim2real": CHECK},
    })

    run_id = _start_run(mwaa, workflow_arn)
    ctx.on_cleanup(lambda r=run_id: _run_settled(mwaa, workflow_arn, r, _budget(ctx, 300)))
    assert isinstance(run_id, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.\-_]{0,254}", run_id), (
        f"StartWorkflowRun RunId {run_id!r} is not a 1-255 character run id"
    )
    detail = _run_settled(mwaa, workflow_arn, run_id, _budget(ctx, 900))
    assert detail["RunState"] == "SUCCESS", (
        f"run state {detail['RunState']!r}, error {detail.get('ErrorMessage')!r}; expected SUCCESS"
    )
    tasks = mwaa.list_task_instances(WorkflowArn=workflow_arn, RunId=run_id)["TaskInstances"]
    states = [t["Status"] for t in tasks]
    assert states == ["SUCCESS"], f"task instance states {states!r}, expected one SUCCESS"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
