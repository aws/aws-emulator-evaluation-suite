"""create-workflow-key-policy-without-logs-statement-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "create-workflow-key-policy-without-logs-statement-rejected"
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


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` meets; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _execution_role(ctx, iam, bucket, key_arns):
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
         "Resource": key_arns},
    ]}
    return _role(ctx, iam, "kms-exec", {"Service": "airflow-serverless.amazonaws.com"}, policy)[1]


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


def _listed_after(ctx, mwaa, prefix, name):
    """Names under ``prefix`` once ListWorkflows shows ``name``, polled while the list settles."""
    deadline = time.monotonic() + _budget(ctx, 60)
    while True:
        names = _workflow_names(mwaa, prefix)
        if name in names or time.monotonic() > deadline:
            return names
        time.sleep(2)


def _workflow_names(mwaa, prefix):
    names, token = set(), None
    while True:
        page = mwaa.list_workflows(**({"NextToken": token} if token else {}))
        names |= {w["Name"] for w in page.get("Workflows", []) if w["Name"].startswith(prefix)}
        token = page.get("NextToken")
        if not token:
            return names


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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateWorkflow refuses a customer managed key whose policy does not let CloudWatch Logs use
    it with AccessDeniedException, creates nothing, and accepts the same call once the policy does.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/data-protection.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    mwaa = ctx.client("mwaa-serverless")
    logs = ctx.client("logs")

    usable_key = _new_key(ctx, kms, logs_statement=True)
    bare_key = _new_key(ctx, kms, logs_statement=False)
    bucket = _definition_bucket(ctx, s3, "kmslogs")
    role_arn = _execution_role(ctx, iam, bucket, [usable_key, bare_key])
    prefix = ctx.unique_name("sim2real-xsvc-kmslogs-")
    ctx.on_cleanup(lambda p=prefix: _reap_workflow_log_groups(logs, p, _budget(ctx, 120)))

    def request(name, key_arn):
        return {
            "Name": name,
            "DefinitionS3Location": {"Bucket": bucket, "ObjectKey": _DAG_KEY},
            "RoleArn": role_arn,
            "EncryptionConfiguration": {"Type": "CUSTOMER_MANAGED_KEY", "KmsKeyId": key_arn},
            "Tags": {"sim2real": CHECK},
        }

    control_name = f"{prefix}-ok"
    control_arn = _create_workflow(ctx, mwaa, request(control_name, usable_key))
    control = mwaa.get_workflow(WorkflowArn=control_arn)["EncryptionConfiguration"]
    assert control == {"Type": "CUSTOMER_MANAGED_KEY", "KmsKeyId": usable_key}, (
        f"control workflow EncryptionConfiguration {control!r}"
    )

    refused_name = f"{prefix}-bare"
    ctx.on_cleanup(lambda: _drop_by_name(mwaa, refused_name, ctx))
    got = _refusal(lambda: mwaa.create_workflow(**request(refused_name, bare_key)))
    assert got == ("AccessDeniedException", "Access denied to logGroup or KmsKey"), (
        f"CreateWorkflow with a key CloudWatch Logs may not use answered {got!r}"
    )
    names = _listed_after(ctx, mwaa, prefix, control_name)
    assert refused_name not in names and control_name in names, (
        f"workflows under the run prefix after the refusal: {sorted(names)!r}"
    )

    kms.put_key_policy(KeyId=bare_key, PolicyName="default",
                       Policy=json.dumps(_key_policy(ctx, logs_statement=True)))
    restored_arn = _create_workflow(ctx, mwaa, request(refused_name, bare_key))
    restored = mwaa.get_workflow(WorkflowArn=restored_arn)
    assert restored["Name"] == refused_name, f"restored workflow name {restored['Name']!r}"
    assert restored["EncryptionConfiguration"] == {
        "Type": "CUSTOMER_MANAGED_KEY", "KmsKeyId": bare_key}, (
        f"restored workflow EncryptionConfiguration {restored['EncryptionConfiguration']!r}"
    )


def _drop_by_name(mwaa, name, ctx):
    """Delete a workflow of this name, should the refused create have made one."""
    token = None
    while True:
        page = mwaa.list_workflows(**({"NextToken": token} if token else {}))
        for w in page.get("Workflows", []):
            if w["Name"] == name:
                _delete_workflow_and_wait(mwaa, w["WorkflowArn"], _budget(ctx, 240))
        token = page.get("NextToken")
        if not token:
            return


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
