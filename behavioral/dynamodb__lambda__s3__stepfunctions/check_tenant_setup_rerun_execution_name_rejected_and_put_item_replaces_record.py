"""tenant-setup-rerun-execution-name-rejected-and-put-item-replaces-record."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-setup-rerun-execution-name-rejected-and-put-item-replaces-record"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "s3", "stepfunctions"]

_EDGE_DOMAIN = "sim2real-edge.example.com"


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartExecution on the closed execution's name is refused with ExecutionAlreadyExists, and
    re-seeding first is not idempotent: PutItem REPLACES the whole item, so the PROVISIONED
    tenant reverts to PENDING, losing its URL, file count and stage timestamps.
    """
    est = _provisioning_estate(ctx, distribution_domain=_EDGE_DOMAIN)
    sfn = ctx.client("stepfunctions")
    tid = _TENANTS[0][0]

    _seed_pending(ctx, est["table"])
    first = _execute_assumed(ctx, est["sm"], f"{tid}-setup", {"tenant_id": tid})
    setup_name = first["name"]
    assert first["status"] == "SUCCEEDED", (
        f"the first setup run ended {first['status']!r}: {first.get('error')!r} {first.get('cause')!r}"
    )
    rec = _item(ctx, est["table"], tid)
    assert rec.get("status") == "PROVISIONED" and "tenant_url" in rec, f"after setup the record is {rec!r}"

    # Setup, second run: re-seed, then the same deterministic execution name.
    _seed_pending(ctx, est["table"])
    code, message = _error_code_and_message(lambda: sfn.start_execution(
        stateMachineArn=est["sm"], name=setup_name, input=json.dumps({"tenant_id": tid})))
    expected_message = f"Execution Already Exists: '{first['executionArn']}'"
    assert (code, message) == ("ExecutionAlreadyExists", expected_message), (
        f"re-starting a closed execution name returned {(code, message)!r}, expected "
        f"('ExecutionAlreadyExists', {expected_message!r})"
    )
    named = [e for page in sfn.get_paginator("list_executions").paginate(
                 stateMachineArn=est["sm"], statusFilter="SUCCEEDED")
             for e in page["executions"] if e["name"] == setup_name]
    assert [e["executionArn"] for e in named] == [first["executionArn"]], (
        f"SUCCEEDED executions named {setup_name}: {named!r}"
    )
    every = [e for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=est["sm"])
             for e in page["executions"] if e["name"] == setup_name]
    assert len(every) == 1, f"the refused start still created an execution: {every!r}"

    rec = _item(ctx, est["table"], tid)
    assert rec.get("status") == "PENDING", f"the re-seeded record reads status {rec.get('status')!r}"
    dropped = sorted({"tenant_url", "file_count", "provisioned_at", "url_configured_at",
                      "keyspace_provisioned_at"} & set(rec))
    assert dropped == [], f"PutItem merged instead of replacing; still present: {dropped!r} in {rec!r}"
    keys = sorted(o["Key"] for o in ctx.client("s3").list_objects_v2(
        Bucket=est["bucket"]).get("Contents") or [])
    assert keys == [f"{tid}/app.js", f"{tid}/index.html"], f"the bucket lists {keys!r}"


def _error_code_and_message(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message") or ""
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


# ===== helpers =====
#: The four handlers under the stack's cdk_app/assets/, byte for byte. The provisioning workflow is
#: these, chained by LambdaInvoke tasks with outputPath $.Payload.
_PROVISION_KEYSPACE_SRC = '''import json
import boto3
import os
from datetime import datetime

s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")


def handler(event, context):
    """Provision S3 keyspace for tenant"""
    tenant_id = event["tenant_id"]
    table_name = os.environ["TENANTS_TABLE_NAME"]
    bucket_name = os.environ["TENANT_SERVICES_BUCKET"]

    table = dynamodb.Table(table_name)

    # Create tenant keyspace (folder) in S3 with sample files
    index_html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Tenant: {tenant_id}</title>
    <script src="app.js"></script>
</head>
<body>
    <h1>Welcome to {tenant_id}</h1>
    <p>This is your tenant application.</p>
    <div id="tenant-info"></div>
</body>
</html>"""

    app_js = f"""
document.addEventListener('DOMContentLoaded', function() {{
    document.getElementById('tenant-info').innerHTML = 
        '<p>Tenant ID: {tenant_id}</p>' +
        '<p>Loaded at: ' + new Date().toISOString() + '</p>';
}});
"""

    # Upload files to S3
    s3.put_object(
        Bucket=bucket_name,
        Key=f"{tenant_id}/index.html",
        Body=index_html.encode("utf-8"),
        ContentType="text/html",
    )

    s3.put_object(
        Bucket=bucket_name,
        Key=f"{tenant_id}/app.js",
        Body=app_js.encode("utf-8"),
        ContentType="application/javascript",
    )

    # Update DynamoDB with keyspace provisioned status
    table.update_item(
        Key={"tenant_id": tenant_id},
        UpdateExpression="SET #status = :status, keyspace_provisioned_at = :timestamp, file_count = :count",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "KEYSPACE_PROVISIONED",
            ":timestamp": datetime.utcnow().isoformat(),
            ":count": 2,
        },
    )

    return {"tenant_id": tenant_id, "keyspace_provisioned": True, "file_count": 2}
'''

_CONFIGURE_TENANT_URL_SRC = '''import json
import boto3
import os
from datetime import datetime

dynamodb = boto3.resource("dynamodb")


def handler(event, context):
    """Update tenant record with CloudFront URL"""
    tenant_id = event["tenant_id"]
    table_name = os.environ["TENANTS_TABLE_NAME"]
    distribution_domain = os.environ["DISTRIBUTION_DOMAIN"]

    table = dynamodb.Table(table_name)

    tenant_url = f"https://{distribution_domain}/{tenant_id}/"

    table.update_item(
        Key={"tenant_id": tenant_id},
        UpdateExpression="SET #status = :status, tenant_url = :url, url_configured_at = :timestamp",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "URL_CONFIGURED",
            ":url": tenant_url,
            ":timestamp": datetime.utcnow().isoformat(),
        },
    )

    return {"tenant_id": tenant_id, "tenant_url": tenant_url, "url_configured": True}
'''

_CHECK_TENANT_CONTENT_SRC = '''import json
import boto3
import os

s3 = boto3.client("s3")


def handler(event, context):
    """Check if tenant content exists in S3"""
    tenant_id = event["tenant_id"]
    bucket_name = os.environ["TENANT_SERVICES_BUCKET"]

    # Check for required files
    required_files = ["index.html", "app.js"]
    files_exist = []

    for file_name in required_files:
        key = f"{tenant_id}/{file_name}"
        try:
            s3.head_object(Bucket=bucket_name, Key=key)
            files_exist.append(file_name)
        except:
            pass

    content_ready = len(files_exist) == len(required_files)

    return {
        "tenant_id": tenant_id,
        "content_ready": content_ready,
        "files_found": files_exist,
    }
'''

_COMPLETE_PROVISIONING_SRC = '''import json
import boto3
import os
from datetime import datetime

dynamodb = boto3.resource("dynamodb")


def handler(event, context):
    """Complete tenant provisioning"""
    tenant_id = event["tenant_id"]
    table_name = os.environ["TENANTS_TABLE_NAME"]

    table = dynamodb.Table(table_name)

    table.update_item(
        Key={"tenant_id": tenant_id},
        UpdateExpression="SET #status = :status, provisioned_at = :timestamp",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "PROVISIONED",
            ":timestamp": datetime.utcnow().isoformat(),
        },
    )

    return {"tenant_id": tenant_id, "provisioning_complete": True}
'''

#: (state name, handler source, timeout s, env keys) in workflow order -- the stack's chain.
_STEPS = (
    ("ProvisionTenantKeyspace", _PROVISION_KEYSPACE_SRC, 60, ("TENANTS_TABLE_NAME", "TENANT_SERVICES_BUCKET")),
    ("ConfigureTenantUrl", _CONFIGURE_TENANT_URL_SRC, 30, ("TENANTS_TABLE_NAME", "DISTRIBUTION_DOMAIN")),
    ("CheckTenantContent", _CHECK_TENANT_CONTENT_SRC, 30, ("TENANT_SERVICES_BUCKET",)),
    ("CompleteProvisioning", _COMPLETE_PROVISIONING_SRC, 30, ("TENANTS_TABLE_NAME",)),
)

#: The two tenants the setup phase seeds, and the owner it stamps on both.
_TENANTS = (("basalt-tenant", "basalt@example.com"), ("onyx-test", "onyx@example.com"))
_OWNER = "synthetic-user-id"

#: The retry CDK's LambdaInvoke adds by default (retryOnServiceExceptions).
_LAMBDA_RETRY = [{
    "ErrorEquals": ["Lambda.ClientExecutionTimeoutException", "Lambda.ServiceException",
                    "Lambda.AWSLambdaException", "Lambda.SdkClientException"],
    "IntervalSeconds": 2, "MaxAttempts": 6, "BackoffRate": 2,
}]

_MANAGED_TAG = {"Key": "sim2real:managed", "Value": "true"}

#: Fresh IAM roles are not immediately assumable by Lambda / Step Functions; the specific refusal is
#: retried for at most this long. Executions are polled to a terminal status for at most this long.
_PROPAGATION_DEADLINE_S = 180
_BARRIER_STREAK = 4
_EXECUTION_DEADLINE_S = 240


def _zip(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("index.py")
        info.external_attr = 0o644 << 16
        zf.writestr(info, src)
    return buf.getvalue()


def _definition(fn_arns: list[str]) -> str:
    """The CDK chain: four LambdaInvoke tasks, outputPath $.Payload, 15-minute workflow timeout."""
    states = {}
    for i, ((state, *_), arn) in enumerate(zip(_STEPS, fn_arns)):
        st = {"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
              "Parameters": {"FunctionName": arn, "Payload.$": "$"},
              "OutputPath": "$.Payload", "Retry": _LAMBDA_RETRY}
        if i + 1 < len(_STEPS):
            st["Next"] = _STEPS[i + 1][0]
        else:
            st["End"] = True
        states[state] = st
    return json.dumps({"StartAt": _STEPS[0][0], "States": states, "TimeoutSeconds": 900})


def _tenants_table(ctx) -> str:
    """The stack's TenantsTable: tenant_id hash key, on-demand, OwnerIndex GSI projecting ALL."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-tenants-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "tenant_id", "AttributeType": "S"},
                              {"AttributeName": "owner_user_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "tenant_id", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": "OwnerIndex",
            "KeySchema": [{"AttributeName": "owner_user_id", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[_MANAGED_TAG],
    )
    ctx.on_cleanup(lambda: _drop_table(ctx, name))
    return name


def _services_bucket(ctx) -> str:
    """The stack's TenantServicesBucket (versioned, SSE-S3, public access blocked)."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tenant-svc-")
    kw = {"Bucket": bucket}
    # us-east-1 alone REJECTS an explicit LocationConstraint, so only that value is special-cased.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_MANAGED_TAG]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}],
    })
    return bucket


def _role(ctx, prefix: str, service: str, policy: dict) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }), Tags=[_MANAGED_TAG])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    return arn


def _provisioning_estate(ctx, *, distribution_domain: str, bucket: str = "") -> dict:
    """Table, bucket, the four functions and the workflow -- the stack minus its CloudFront half.

    The functions' role deliberately carries NO CloudWatch Logs permission (the stack's has the
    basic execution policy): that keeps every invocation from minting an /aws/lambda/<fn> log group
    that outlives the function, and nothing here reads the logs.
    """
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    table = _tenants_table(ctx)
    bucket = bucket or _services_bucket(ctx)
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}"
    fn_role = _role(ctx, "sim2real-tenant-fn-", "lambda.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                                           "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
             "Resource": [table_arn, f"{table_arn}/index/*"]},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        ]})
    env_all = {"TENANTS_TABLE_NAME": table, "TENANT_SERVICES_BUCKET": bucket,
               "DISTRIBUTION_DOMAIN": distribution_domain}
    fn_arns: list[str] = []
    for state, src, timeout, env_keys in _STEPS:
        name = ctx.unique_name(f"sim2real-{state.lower()[:18]}-")
        kwargs = dict(FunctionName=name, Runtime="python3.12", Role=fn_role, Handler="index.handler",
                      Code={"ZipFile": _zip(src)}, Timeout=timeout,
                      Environment={"Variables": {k: env_all[k] for k in env_keys}},
                      Tags={_MANAGED_TAG["Key"]: _MANAGED_TAG["Value"]})
        arn = _retry_refusal(lambda kw=kwargs: lam.create_function(**kw)["FunctionArn"],
                             "InvalidParameterValueException")
        ctx.on_cleanup(lambda n=name: _drop_function(ctx, n))
        fn_arns.append(arn)
    for arn in fn_arns:
        lam.get_waiter("function_active_v2").wait(FunctionName=arn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    sm_role = _role(ctx, "sim2real-tenant-sfn-", "states.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction",
             "Resource": fn_arns + [f"{a}:*" for a in fn_arns]},
            {"Effect": "Allow", "Action": ["xray:PutTraceSegments", "xray:PutTelemetryRecords",
                                           "xray:GetSamplingRules", "xray:GetSamplingTargets"],
             "Resource": "*"},
        ]})
    sm_name = ctx.unique_name("sim2real-tenant-provisioning-")
    sm_arn = _retry_refusal(lambda: sfn.create_state_machine(
        name=sm_name, definition=_definition(fn_arns), roleArn=sm_role, type="STANDARD",
        tracingConfiguration={"enabled": True},
        tags=[{"key": _MANAGED_TAG["Key"], "value": _MANAGED_TAG["Value"]}])["stateMachineArn"],
        "AccessDeniedException")
    ctx.on_cleanup(lambda: _drop_state_machine(ctx, sm_arn))
    _await_workflow_role(ctx, sm_arn)
    _poll(lambda: ctx.client("dynamodb").describe_table(TableName=table)["Table"],
          lambda t: t["TableStatus"] == "ACTIVE"
          and all(g["IndexStatus"] == "ACTIVE" for g in t.get("GlobalSecondaryIndexes") or []),
          timeout_s=300, description=f"table {table} and its OwnerIndex ACTIVE")
    return {"table": table, "bucket": bucket, "fn_arns": fn_arns, "sm": sm_arn, "sm_name": sm_name,
            "sm_role": sm_role, "fn_role": fn_role}


def _await_workflow_role(ctx, sm_arn: str) -> int:
    """Barrier: a fresh Step Functions role is refused for a while AT EXECUTION TIME.

    Measured on real AWS: the first executions fail `States.TaskFailed` with "states.amazonaws.com
    is not authorized to assume the provided role" -- the SAME status as a workflow fault. So before
    any graded execution, start probe executions whose input has no tenant_id: once the role is
    assumable the first task runs and fails with the handler's KeyError, having written nothing.
    One KeyError is not enough: measured, an execution right after a first successful assume was
    refused again, so the barrier needs _BARRIER_STREAK consecutive assumes. Only the assume-role
    refusal is retried, bounded. Returns how many probes it took.
    """
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    attempt = streak = 0
    while True:
        attempt += 1
        got = _execute(ctx, sm_arn, f"role-barrier-{attempt}", {"role_barrier": True})
        if got.get("error") == "KeyError":
            streak += 1
            if streak >= _BARRIER_STREAK:
                return attempt
            continue
        streak = 0
        assumed = "not authorized to assume" not in (got.get("cause") or "")
        assert not assumed and time.monotonic() < deadline, (
            f"role barrier execution {attempt} ended {got['status']!r}: {got.get('error')!r} "
            f"{(got.get('cause') or '')[:300]!r}"
        )
        time.sleep(5)


def _execute_assumed(ctx, sm_arn: str, name: str, payload: dict) -> dict:
    """_execute, re-run under a suffixed name ONLY when Step Functions could not assume its role.

    The barrier above is necessary but measured insufficient: an execution started after four
    consecutive successful assumes was still refused. That refusal is an IAM propagation race, not
    the workflow's behavior, so it alone is retried (bounded); any other outcome is returned as is.
    The handlers are overwrite-idempotent, so a re-run converges to the same records and objects.
    """
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    attempt = 0
    while True:
        attempt += 1
        got = _execute(ctx, sm_arn, name if attempt == 1 else f"{name}-r{attempt}", payload)
        refused = "not authorized to assume" in (got.get("cause") or "")
        if not refused or time.monotonic() > deadline:
            return got
        time.sleep(5)


def _seed_pending(ctx, table: str) -> None:
    """The setup phase's seeding: each tenant PENDING, owned by the synthetic user."""
    ddb = ctx.client("dynamodb")
    for tid, email in _TENANTS:
        ddb.put_item(TableName=table, Item={
            "tenant_id": {"S": tid}, "owner_user_id": {"S": _OWNER}, "email": {"S": email},
            "status": {"S": "PENDING"}, "created_at": {"S": "2026-01-01T00:00:00"},
        })


def _execute(ctx, sm_arn: str, name: str, payload: dict) -> dict:
    """Start one execution by name and poll it to a terminal status; return describe_execution."""
    sfn = ctx.client("stepfunctions")
    arn = sfn.start_execution(stateMachineArn=sm_arn, name=name, input=json.dumps(payload))["executionArn"]
    return _poll(lambda: sfn.describe_execution(executionArn=arn),
                 lambda d: d["status"] != "RUNNING", timeout_s=_EXECUTION_DEADLINE_S, interval_s=3,
                 description=f"execution {name} terminal")


def _states_entered(ctx, execution_arn: str) -> list[str]:
    names: list[str] = []
    for page in ctx.client("stepfunctions").get_paginator("get_execution_history").paginate(
            executionArn=execution_arn):
        names += [e["stateEnteredEventDetails"]["name"] for e in page["events"]
                  if e["type"] == "TaskStateEntered"]
    return names


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _retry_refusal(fn, code: str):
    """Retry ONE specific propagation refusal (a fresh role not yet assumable), bounded."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _item(ctx, table: str, tid: str) -> dict:
    got = ctx.client("dynamodb").get_item(TableName=table, Key={"tenant_id": {"S": tid}},
                                          ConsistentRead=True)
    return {k: next(iter(v.values())) for k, v in (got.get("Item") or {}).items()}


def _drop_table(ctx, name: str) -> None:
    try:
        ctx.client("dynamodb").delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_function(ctx, name: str) -> None:
    try:
        ctx.client("lambda").delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_state_machine(ctx, arn: str) -> None:
    try:
        ctx.client("stepfunctions").delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise


def _drop_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _drop_bucket(ctx, bucket: str) -> None:
    if _empty_bucket(ctx, bucket) != 0:
        raise RuntimeError(f"bucket {bucket} not empty; delete skipped")
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
