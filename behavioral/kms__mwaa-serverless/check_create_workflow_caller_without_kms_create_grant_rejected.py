"""create-workflow-caller-without-kms-create-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "create-workflow-caller-without-kms-create-grant-rejected"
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


def _create_workflow(ctx, mwaa, request, retry_code="AccessDeniedException", owner=None):
    """CreateWorkflow, retrying ``retry_code`` a bounded number of times while IAM propagates."""
    owner = mwaa if owner is None else owner
    for attempt in range(8):
        try:
            arn = mwaa.create_workflow(**request)["WorkflowArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda a=arn: _delete_workflow_and_wait(owner, a, _budget(ctx, 240)))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:airflow-serverless:{re.escape(ctx.region)}:{ctx.account}"
        rf":workflow/{re.escape(request['Name'])}-[a-zA-Z0-9]{{10}}",
        arn,
    ), f"CreateWorkflow WorkflowArn {arn!r} is not a workflow ARN for the name sent"
    return arn


def _workflow_names(mwaa, prefix):
    names, token = set(), None
    while True:
        page = mwaa.list_workflows(**({"NextToken": token} if token else {}))
        names |= {w["Name"] for w in page.get("Workflows", []) if w["Name"].startswith(prefix)}
        token = page.get("NextToken")
        if not token:
            return names


def _caller_policy(ctx, bucket, exec_role_arn, key_arn, with_create_grant):
    kms_actions = ["kms:Decrypt", "kms:GenerateDataKey"]
    if with_create_grant:
        kms_actions.append("kms:CreateGrant")
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["airflow-serverless:CreateWorkflow", "airflow-serverless:ListWorkflows"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": exec_role_arn},
        {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": "*",
         "Condition": {"StringEquals": {
             "iam:AWSServiceName": "airflow-serverless.amazonaws.com"}}},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:DescribeLogGroups", "logs:PutRetentionPolicy",
                    "logs:AssociateKmsKey", "logs:TagResource"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*"},
        {"Effect": "Allow", "Action": "kms:DescribeKey", "Resource": key_arn,
         "Condition": {"StringEquals": {
             "kms:ViaService": f"airflow-serverless.{ctx.region}.amazonaws.com"}}},
        {"Effect": "Allow", "Action": kms_actions, "Resource": key_arn,
         "Condition": {
             "ArnLike": {"kms:EncryptionContext:aws:airflow-serverless:workflow-arn":
                         f"arn:aws:airflow-serverless:{ctx.region}:*:*"},
             "StringEquals": {"kms:ViaService": f"airflow-serverless.{ctx.region}.amazonaws.com"},
         }},
    ]}


def _caller_client(ctx, sts, role_arn):
    creds = None
    for attempt in range(8):  # a new role cannot be assumed until IAM propagates it
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="workflow-author",
                                    DurationSeconds=900)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    return ctx.client("mwaa-serverless", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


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
    """CreateWorkflow on a customer managed key calls kms:CreateGrant as the caller: without it the
    caller is refused with AccessDeniedException naming that action, and with it, scoped by
    kms:ViaService and the workflow-ARN encryption context, the identical call succeeds.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/data-protection.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    mwaa = ctx.client("mwaa-serverless")
    logs = ctx.client("logs")

    key_arn = _new_key(ctx, kms)
    bucket = _definition_bucket(ctx, s3, "kmsgrant")
    exec_arn = _execution_role(ctx, iam, bucket, [key_arn])
    caller_name, caller_arn = _role(
        ctx, iam, "kms-caller", {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        _caller_policy(ctx, bucket, exec_arn, key_arn, with_create_grant=False),
    )
    author = _caller_client(ctx, sts, caller_arn)
    prefix = ctx.unique_name("sim2real-xsvc-kmsgrant-")
    ctx.on_cleanup(lambda p=prefix: _reap_workflow_log_groups(logs, p, _budget(ctx, 120)))
    name = f"{prefix}-wf"
    request = {
        "Name": name,
        "DefinitionS3Location": {"Bucket": bucket, "ObjectKey": _DAG_KEY},
        "RoleArn": exec_arn,
        "EncryptionConfiguration": {"Type": "CUSTOMER_MANAGED_KEY", "KmsKeyId": key_arn},
    }

    for attempt in range(8):  # the caller's own permissions reach the service once IAM propagates
        try:
            author.list_workflows(MaxResults=1)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))

    ctx.on_cleanup(lambda: _drop_by_name(mwaa, name, ctx))
    code, message = _refusal(lambda: author.create_workflow(**request))
    partition = key_arn.split(":")[1]
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_name}/workflow-author"
    # The text after "Go to" carries a per-request authorization id and request id.
    head, _, tail = message.partition(" Go to ")
    got = (code, head)
    assert got == ("AccessDeniedException", (
        f"User: {session_arn} is not authorized to perform: kms:CreateGrant on resource: "
        f"{key_arn} because no identity-based policy allows the kms:CreateGrant action."
    )), f"CreateWorkflow by a caller without kms:CreateGrant answered {(code, message)!r}"
    assert re.search(r"authorization id: [a-z0-9]+ ", tail), (
        f"refusal tail carries no authorization id: {tail!r}"
    )
    assert name not in _workflow_names(mwaa, prefix), "the refused CreateWorkflow left a workflow"

    iam.put_role_policy(
        RoleName=caller_name, PolicyName="access",
        PolicyDocument=json.dumps(
            _caller_policy(ctx, bucket, exec_arn, key_arn, with_create_grant=True)),
    )
    workflow_arn = _create_workflow(ctx, author, request, owner=mwaa)
    got_back = mwaa.get_workflow(WorkflowArn=workflow_arn)
    assert got_back["Name"] == name and got_back["EncryptionConfiguration"] == {
        "Type": "CUSTOMER_MANAGED_KEY", "KmsKeyId": key_arn}, (
        f"workflow made once kms:CreateGrant was allowed: name {got_back['Name']!r}, "
        f"encryption {got_back['EncryptionConfiguration']!r}"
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
