"""stage-conditional-putitem-rewrite-rejected-as-409-item-unchanged."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-conditional-putitem-rewrite-rejected-as-409-item-unchanged"
GROUP = "integration"
SERVICES = ["apigateway", "dynamodb"]

_STAGE = "live"


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; only the listed not-found codes count as already deleted."""
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _keys(ctx):
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "the runner handed no credentials to sign stage requests with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN"))


def _put(ctx, creds, url: str, payload: dict):
    """A SigV4-signed (execute-api) PUT of ``payload``; returns (status, parsed body or text)."""
    data = json.dumps(payload).encode()
    req = AWSRequest(method="PUT", url=url, data=data,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=data, method="PUT", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=_tls(ctx)) as resp:
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read().decode()
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


def _tls(ctx):
    import ssl

    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _note(ddb, table: str, key: str):
    item = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
    return None if item is None else item["note"]["S"]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage PUT whose DynamoDB PutItem carries attribute_not_exists is refused on a rewrite.

    The 400 maps to the stage's 409 with the DynamoDB error type, the stored item keeps its first
    value, and the same request for a new key is stored.
    """
    apigw, ddb, iam = ctx.client("apigateway"), ctx.client("dynamodb"), ctx.client("iam")
    table = ctx.unique_name("sim2real-condput-")
    tag = [{"Key": "sim2real", "Value": table}]

    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}], Tags=tag)
    ctx.on_cleanup(_undo(lambda: (ddb.delete_table(TableName=table),
                                  ddb.get_waiter("table_not_exists").wait(
                                      TableName=table,
                                      WaiterConfig={"Delay": 2, "MaxAttempts": 90})),
                         "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = iam.create_role(
        RoleName=table, Tags=tag,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=table), "NoSuchEntity"))
    iam.put_role_policy(RoleName=table, PolicyName="put-item", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=table, PolicyName="put-item"),
                         "NoSuchEntity"))

    api = apigw.create_rest_api(name=table, endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": table})["id"]
    ctx.on_cleanup(_undo(lambda: apigw.delete_rest_api(restApiId=api), "NotFoundException"))
    root = [r["id"] for r in apigw.get_resources(restApiId=api)["items"] if r["path"] == "/"][0]
    items = apigw.create_resource(restApiId=api, parentId=root, pathPart="items")["id"]
    leaf = apigw.create_resource(restApiId=api, parentId=items, pathPart="{id}")["id"]
    apigw.put_method(restApiId=api, resourceId=leaf, httpMethod="PUT", authorizationType="AWS_IAM")
    request_template = (
        '{"TableName": "' + table + '", '
        '"Item": {"pk": {"S": "$input.params(\'id\')"}, '
        '"note": {"S": "$util.escapeJavaScript($input.path(\'$.note\'))"}}, '
        '"ConditionExpression": "attribute_not_exists(pk)"}'
    )
    apigw.put_integration(
        restApiId=api, resourceId=leaf, httpMethod="PUT", type="AWS",
        integrationHttpMethod="POST", credentials=role["Arn"],
        uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/PutItem",
        passthroughBehavior="NEVER", requestTemplates={"application/json": request_template})
    for code in ("200", "409"):
        apigw.put_method_response(restApiId=api, resourceId=leaf, httpMethod="PUT",
                                  statusCode=code)
    apigw.put_integration_response(
        restApiId=api, resourceId=leaf, httpMethod="PUT", statusCode="200",
        responseTemplates={"application/json": '{"stored": "$input.params(\'id\')"}'})
    apigw.put_integration_response(
        restApiId=api, resourceId=leaf, httpMethod="PUT", statusCode="409", selectionPattern="400",
        responseTemplates={"application/json":
                           '{"type": "$input.path(\'$.__type\')", '
                           '"message": "$input.path(\'$.message\')"}'})
    apigw.create_deployment(restApiId=api, stageName=_STAGE)

    creds = _keys(ctx)
    base = ctx.api_url(api, _STAGE)
    first, second = ctx.unique_name("first-"), ctx.unique_name("second-")

    # A new deployment and a new role both settle asynchronously: retry a warm-up key only.
    warm = ctx.unique_name("warm-")
    status, body = 0, None
    for attempt in range(10):
        status, body = _put(ctx, creds, f"{base}/items/{warm}", {"note": "warm"})
        if status in (200, 409):
            break
        time.sleep(min(2 * 2 ** attempt, 20))
    assert status in (200, 409), f"stage never served the integration: {status} {body!r}"

    status, body = _put(ctx, creds, f"{base}/items/alpha", {"note": first})
    assert (status, body) == (200, {"stored": "alpha"}), f"first write answered {status} {body!r}"
    assert _note(ddb, table, "alpha") == first, "the first write did not reach the table"

    status, body = _put(ctx, creds, f"{base}/items/alpha", {"note": second})
    want = {"type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
            "message": "The conditional request failed"}
    assert (status, body) == (409, want), f"rewrite answered {status} {body!r}, expected 409 {want!r}"
    kept = _note(ddb, table, "alpha")
    assert kept == first, f"the refused rewrite changed the item to {kept!r}"

    status, body = _put(ctx, creds, f"{base}/items/beta", {"note": second})
    assert (status, body) == (200, {"stored": "beta"}), f"new-key write answered {status} {body!r}"
    assert _note(ddb, table, "beta") == second, "the new-key write did not reach the table"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
