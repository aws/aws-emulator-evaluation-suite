"""customer-managed-key-workflow-grants-scoped-to-workflow-arn-and-retired-on-delete."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "customer-managed-key-workflow-grants-scoped-to-workflow-arn-and-retired-on-delete"
GROUP = "encryption"
SERVICES = ["kms", "mwaa-serverless"]

_CONTEXT_KEY = "aws:airflow-serverless:workflow-arn"
_DAG = (
    "grant_probe:\n"
    '  start_date: "2024-01-01"\n'
    "  schedule: null\n"
    "  tasks:\n"
    "    say:\n"
    "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
    '      bash_command: "echo grant-probe"\n'
)


def _key_policy(ctx):
    """The account administers the key; CloudWatch Logs may use it for this account's log groups."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LogsEncrypt", "Effect": "Allow",
             "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKey*", "kms:Describe*"],
             "Resource": "*",
             "Condition": {"ArnLike": {
                 "kms:EncryptionContext:aws:logs:arn":
                     f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*"}}},
        ],
    }


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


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
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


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


def _grants_for(kms, key_id, workflow_arn):
    found, marker = [], None
    while True:
        page = kms.list_grants(KeyId=key_id, **({"Marker": marker} if marker else {}))
        for grant in page["Grants"]:
            subset = grant.get("Constraints", {}).get("EncryptionContextSubset", {})
            if subset.get(_CONTEXT_KEY) == workflow_arn:
                found.append(grant)
        if not page.get("Truncated"):
            return found
        marker = page["NextMarker"]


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


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A workflow made with a customer managed key holds KMS grants on that key constrained to its
    own workflow ARN, and deleting the workflow retires every one of them.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/data-protection.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    mwaa = ctx.client("mwaa-serverless")
    logs = ctx.client("logs")

    key_id = kms.create_key(
        Description="sim2real workflow encryption key",
        Policy=json.dumps(_key_policy(ctx)),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey KeyId {key_id!r} is not a key UUID"
    )
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}",
        key_arn,
    ), f"DescribeKey Arn {key_arn!r} is not this Region's and account's ARN for the key created"

    bucket = ctx.unique_name("sim2real-xsvc-grant-").lower()[:63].rstrip("-")
    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_and_delete(s3, b), "NoSuchBucket"))
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_object(Bucket=bucket, Key="dags/grant_probe.yaml", Body=_DAG.encode())

    role_name = ctx.unique_name("sim2real-xsvc-grant-exec-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "airflow-serverless.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    role_pattern = rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}"
    assert re.fullmatch(role_pattern, role_arn), (
        f"CreateRole Arn {role_arn!r} is not this account's ARN for the role name sent"
    )
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
             "Resource": key_arn},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="workflow-access",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="workflow-access"),
        "NoSuchEntity",
    ))

    name = ctx.unique_name("sim2real-xsvc-grant-")
    ctx.on_cleanup(lambda p=name: _reap_workflow_log_groups(logs, p, _budget(ctx, 120)))
    request = {
        "Name": name,
        "DefinitionS3Location": {"Bucket": bucket, "ObjectKey": "dags/grant_probe.yaml"},
        "RoleArn": role_arn,
        "EncryptionConfiguration": {"Type": "CUSTOMER_MANAGED_KEY", "KmsKeyId": key_arn},
        "Tags": {"sim2real": CHECK},
    }
    created = None
    for attempt in range(10):  # a new execution role is refused until IAM propagates it
        try:
            created = mwaa.create_workflow(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    workflow_arn = created["WorkflowArn"]
    ctx.on_cleanup(lambda a=workflow_arn: _delete_workflow_and_wait(mwaa, a, _budget(ctx, 240)))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:airflow-serverless:{re.escape(ctx.region)}:{ctx.account}"
        rf":workflow/{re.escape(name)}-[a-zA-Z0-9]{{10}}",
        workflow_arn,
    ), f"CreateWorkflow WorkflowArn {workflow_arn!r} is not a workflow ARN for the name sent"

    got = mwaa.get_workflow(WorkflowArn=workflow_arn)
    enc = got.get("EncryptionConfiguration")
    assert enc is not None and enc.get("Type") == "CUSTOMER_MANAGED_KEY", (
        f"GetWorkflow EncryptionConfiguration {enc!r}, expected Type CUSTOMER_MANAGED_KEY"
    )
    assert enc.get("KmsKeyId") == key_arn, (
        f"GetWorkflow KmsKeyId {enc.get('KmsKeyId')!r} does not name the key the workflow was given"
    )

    grants = _until(
        lambda: _grants_for(kms, key_id, workflow_arn),
        lambda found: len(found) > 0,
        "a grant constrained to the workflow ARN",
        _budget(ctx, 120),
    )
    grantees = sorted({g["GranteePrincipal"] for g in grants})
    expected_grantee = f"airflow-serverless.{ctx.region}.amazonaws.com"
    assert grantees == [expected_grantee], (
        f"grantees of the workflow's grants {grantees!r}, expected only {expected_grantee!r}"
    )
    for grant in grants:
        ops = set(grant["Operations"])
        assert {"Decrypt", "GenerateDataKey"} <= ops, (
            f"grant operations {sorted(ops)!r} lack Decrypt or GenerateDataKey"
        )
        assert grant.get("RetiringPrincipal") == expected_grantee, (
            f"grant retiring principal {grant.get('RetiringPrincipal')!r}, expected {expected_grantee!r}"
        )

    _delete_workflow_and_wait(mwaa, workflow_arn, _budget(ctx, 240))
    leftover = _until(
        lambda: _grants_for(kms, key_id, workflow_arn),
        lambda found: not found,
        "retirement of the workflow's grants",
        _budget(ctx, 180),
    )
    assert leftover == [], f"grants still on the key after the workflow was deleted: {leftover!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
