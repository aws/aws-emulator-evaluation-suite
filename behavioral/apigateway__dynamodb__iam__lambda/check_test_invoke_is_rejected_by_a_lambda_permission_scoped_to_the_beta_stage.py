"""test-invoke-is-rejected-by-a-lambda-permission-scoped-to-the-beta-stage."""
from __future__ import annotations

import io
import json
import sys
import time
import urllib.error
import urllib.request
import zipfile

from boto3.dynamodb.types import TypeSerializer
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-invoke-is-rejected-by-a-lambda-permission-scoped-to-the-beta-stage"
GROUP = "iam-authorization"
SERVICES = ["apigateway", "dynamodb", "iam", "lambda"]

@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """TestInvokeMethod bypasses AWS_IAM auth but not the function's resource policy: with Lambda
    permission scoped to <api>/beta/GET/... only, the test invoke gets 500 while a signed stage GET
    is served; after adding the test-invoke-stage grant the test invoke returns the item (200)."""
    est = _estate(ctx, test_invoke_permission=False)
    _seed(ctx, est)
    ag, lam = ctx.client("apigateway"), ctx.client("lambda")
    reader = _role(ctx, est, "reader", [_allow(f"{est['arn']}/{_STAGE}/GET/*")])
    _await(lambda: _invoke(ctx, _agreement_url(est), _session(ctx, reader)), lambda r: r[0] == 200,
           "the signed stage GET to be served")

    statements = json.loads(lam.get_policy(FunctionName=est["fn"])["Policy"])["Statement"]
    sources = [s["Condition"]["ArnLike"]["AWS:SourceArn"] for s in statements]
    assert sources == [f"{est['arn']}/{_STAGE}/GET/data-agreements/*"], f"the function grants {sources!r}"

    def _test_invoke():
        return ag.test_invoke_method(restApiId=est["api_id"], resourceId=est["child_id"], httpMethod="GET",
                                     pathWithQueryString=f"/data-agreements/{_AGREEMENT_ID}")

    got = _test_invoke()
    assert (got["status"], _json(got["body"])) == (500, {"message": "Internal server error"}), (
        f"the test invoke without a test-invoke-stage grant returned {got['status']!r} {got['body']!r}")

    lam.add_permission(FunctionName=est["fn"], StatementId="apigw-test-invoke-stage",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"{est['arn']}/test-invoke-stage/GET/data-agreements/*")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        got = _test_invoke()
        if got["status"] == 200 or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert got["status"] == 200, f"after the grant the test invoke returned {got['status']!r} {got['body']!r}"
    assert _json(got["body"]) == _AGREEMENT, f"the test invoke served {got['body'][:400]!r}"




#: A PAY_PER_REQUEST table keyed on agreementId, a python3.12 function reading it, and a REGIONAL
#: REST API whose only method, GET /data-agreements/{agreementId}, is AWS_IAM-authorized and
#: Lambda-proxied, deployed to stage "beta". Every physical name is minted from ctx.unique_name.
_STAGE = "beta"
_AGREEMENT_ID = "dua-analytics-001"
_SESSION = "sim2real-agr"
_POLICY = "invoke-execute-api"
_STREAK = 2
#: A new role, function, permission and deployment converge within a minute; the tail is the deadline.
_PROPAGATION_DEADLINE_S = 240
_BASIC_EXECUTION = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
#: What CDK's grantReadData puts on the function's role.
_READ_ACTIONS = ["dynamodb:BatchGetItem", "dynamodb:GetRecords", "dynamodb:GetShardIterator",
                 "dynamodb:Query", "dynamodb:GetItem", "dynamodb:Scan",
                 "dynamodb:ConditionCheckItem", "dynamodb:DescribeTable"]

#: The Lambda handler that reads one agreement from the table.
_HANDLER_PY = '''import json
import os
import boto3

dynamodb = boto3.resource("dynamodb")


def handler(event, context):
    """
    Lambda handler to retrieve data agreement by ID from DynamoDB.
    """
    table_name = os.environ["TABLE_NAME"]
    table = dynamodb.Table(table_name)

    # Extract agreementId from path parameters
    agreement_id = event.get("pathParameters", {}).get("agreementId")

    if not agreement_id:
        return {
            "statusCode": 400,
            "body": json.dumps({"error": "Missing agreementId parameter"}),
        }

    try:
        response = table.get_item(Key={"agreementId": agreement_id})

        if "Item" not in response:
            return {
                "statusCode": 404,
                "body": json.dumps({"error": "Agreement not found"}),
            }

        return {
            "statusCode": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps(response["Item"]),
        }

    except Exception as e:
        return {"statusCode": 500, "body": json.dumps({"error": str(e)})}
'''

#: The one agreement the setup step seeds.
_AGREEMENT = {
    "agreementId": "dua-analytics-001",
    "name": "Data Usage Agreement",
    "type": "DataUsageAgreement",
    "scope": "Global",
    "jsonSchema": json.dumps(
        {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "dataConsumerId": {
                    "type": "string",
                    "description": "Unique identifier for the data consumer",
                },
                "datasetId": {
                    "type": "string",
                    "description": "Identifier for the dataset being accessed",
                },
                "purpose": {
                    "type": "string",
                    "enum": ["analytics", "machine-learning", "reporting", "research"],
                    "description": "Intended use of the data",
                },
                "retentionPeriodDays": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 365,
                    "description": "Number of days data can be retained",
                },
                "allowedRegions": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "AWS regions where data processing is permitted",
                },
                "encryptionRequired": {
                    "type": "boolean",
                    "description": "Whether encryption at rest is mandatory",
                },
            },
            "required": [
                "dataConsumerId",
                "datasetId",
                "purpose",
                "retentionPeriodDays",
            ],
        }
    ),
    "agenticContext": {
        "riskAnalysisContextText": (
            "This agreement governs access to sensitive marketplace transaction data. "
            "Key risk factors to evaluate: (1) Data retention period should not exceed "
            "90 days for PII-containing datasets, (2) Cross-region data transfer requires "
            "additional compliance review, (3) Machine learning purposes require explicit "
            "model governance attestation, (4) Encryption must be enabled for all datasets "
            "classified as confidential or higher."
        )
    },
    "version": "1.2.0",
    "effectiveDate": "2024-01-15T00:00:00Z",
    "expirationDate": "2025-12-31T23:59:59Z",
}


def _ddb_item(item: dict) -> dict:
    return {k: TypeSerializer().serialize(v) for k, v in item.items()}


def _estate(ctx, *, test_invoke_permission: bool = True) -> dict:
    """The table, role, function and API, each cleanup registered right after its create. CDK's
    LambdaIntegration grants the function to the deployed stage AND to test-invoke-stage;
    `test_invoke_permission=False` keeps only the deployed-stage grant."""
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    ag = ctx.client("apigateway")
    account, region = ctx.account, ctx.region
    est = {"account": account}

    table = est["table"] = ctx.unique_name("sim2real-agr-table-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "agreementId", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "agreementId", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    lrole = est["fn_role"] = ctx.unique_name("sim2real-agr-fnrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    lrole_arn = iam.create_role(RoleName=lrole, AssumeRolePolicyDocument=json.dumps(trust),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=lrole))
    iam.attach_role_policy(RoleName=lrole, PolicyArn=_BASIC_EXECUTION)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=lrole, PolicyArn=_BASIC_EXECUTION))
    est["table_arn"] = f"arn:aws:dynamodb:{region}:{account}:table/{table}"
    iam.put_role_policy(RoleName=lrole, PolicyName="TableRead", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _READ_ACTIONS,
                                                "Resource": [est["table_arn"]]}]}))
    ctx.on_cleanup(lambda: _quiet_delete_role_policy(iam, lrole, "TableRead"))

    fn = est["fn"] = ctx.unique_name("sim2real-agr-fn-")
    est["log_group"] = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, est["log_group"]))  # pops AFTER the function delete
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER_PY)
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=lrole_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=30,
                Environment={"Variables": {"TABLE_NAME": table}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A fresh role is not immediately assumable by Lambda; retry the create, bounded.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or time.monotonic() > deadline:
                raise
        time.sleep(3)
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=fn))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    api_id = est["api_id"] = ag.create_rest_api(
        name=ctx.unique_name("sim2real-agr-api-"),
        description="Data Access Aggregator & Auditor Service API (carved)",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ag, api_id))
    root_id = next(r["id"] for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
                   for r in page["items"] if r["path"] == "/")
    parent_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="data-agreements")["id"]
    child_id = est["child_id"] = ag.create_resource(
        restApiId=api_id, parentId=parent_id, pathPart="{agreementId}")["id"]
    ag.put_method(restApiId=api_id, resourceId=child_id, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=child_id, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations")
    est["arn"] = f"arn:aws:execute-api:{region}:{account}:{api_id}"
    stages = [_STAGE, "test-invoke-stage"] if test_invoke_permission else [_STAGE]
    for stage in stages:
        lam.add_permission(FunctionName=fn, StatementId=f"apigw-{stage}", Action="lambda:InvokeFunction",
                           Principal="apigateway.amazonaws.com",
                           SourceArn=f"{est['arn']}/{stage}/GET/data-agreements/*")
    est["deployment_id"] = ag.create_deployment(restApiId=api_id, stageName=_STAGE)["id"]
    est["base"] = ctx.rest_api_url(api_id, _STAGE).rstrip("/")
    return est


def _seed(ctx, est: dict) -> None:
    """Put the one agreement (idempotent by key)."""
    ctx.client("dynamodb").put_item(TableName=est["table"], Item=_ddb_item(_AGREEMENT))


def _quiet_delete_role_policy(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"{role}/{policy}: {exc}") from exc


def _reap_log_group(ctx, group: str) -> None:
    """delete_function leaves /aws/lambda/<fn>, and a late flush can recreate it: delete, then
    re-check over a short bounded window."""
    logs = ctx.client("logs")
    deadline = time.monotonic() + 30
    while True:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise RuntimeError(f"log group {group}: {exc}") from exc
        if time.monotonic() > deadline:
            return
        time.sleep(10)


def _delete_rest_api(ag, api_id: str, budget_s: float = 150.0) -> None:
    """DeleteRestApi is rate-limited per ACCOUNT; retry within a bound and say so on a leak."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise RuntimeError(f"rest api {api_id} not deleted: {code}") from exc
        time.sleep(10)


def _allow(resource: str) -> dict:
    return {"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": resource}


def _role(ctx, est: dict, tag: str, statements) -> dict:
    """A role the caller's account may assume (the stack's AccountPrincipal trust) holding one
    inline execute-api policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-agr-{tag}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{est['account']}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": list(statements)}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY))
    return {"name": name, "arn": arn}


def _session(ctx, role: dict) -> Credentials:
    """Fresh credentials for `role`, with the bounded AccessDenied retry a new trust needs."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            c = sts.assume_role(RoleArn=role["arn"], RoleSessionName=_SESSION)["Credentials"]
            return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(3)


def _invoke(ctx, url: str, creds, method: str = "GET"):
    """(status, lowercased headers, body) of one raw request, SigV4-signed for execute-api."""
    req = AWSRequest(method=method, url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    request = urllib.request.Request(url, method=method, headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(request, timeout=35) as resp:  # noqa: S310 - https stage URL
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read().decode()


def _await(probe, pred, what: str, timeout_s: float = _PROPAGATION_DEADLINE_S):
    """Re-issue probe() until pred holds for _STREAK consecutive responses."""
    deadline = time.monotonic() + timeout_s
    streak, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        streak = streak + 1 if pred(last) else 0
        if streak >= _STREAK:
            return last
        time.sleep(3 if streak == 0 else 1)
    raise AssertionError(f"timed out after {timeout_s}s waiting for {what}; last={last!r}")


def _agreement_url(est: dict, agreement_id: str = _AGREEMENT_ID) -> str:
    return f"{est['base']}/data-agreements/{agreement_id}"


def _json(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
