"""custom-conflict-handler-retry-that-fails-again-rejected."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-conflict-handler-retry-that-fails-again-rejected"
GROUP = "condition-handling"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Tally { id: ID! owner: String version: Int }
type Query { tallyProbe: String }
type Mutation { claimTally(id: ID!, owner: String!, version: Int!, policy: String!): Tally }
schema { query: Query mutation: Mutation }
"""

RESOLVER_JS = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const { id, owner, version } = ctx.args;
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id }),
    attributeValues: util.dynamodb.toMapValues({ owner, version: version + 1 }),
    condition: {
      expression: 'version = :expected',
      expressionValues: util.dynamodb.toMapValues({ ':expected': version }),
      conditionalCheckFailedHandler: { strategy: 'Custom', lambdaArn: '__HANDLER_ARN__' },
    },
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

# "stale" retries with the request's own failing condition; "fresh" re-bases it on the stored item.
HANDLER_PY = """
def handler(event, context):
    mapping = event["requestMapping"]
    if event["arguments"]["policy"] == "stale":
        condition = {
            "expression": mapping["condition"]["expression"],
            "expressionValues": mapping["condition"]["expressionValues"],
            "consistentRead": True,
        }
        values = mapping["attributeValues"]
    else:
        stored = int(event["currentValue"]["version"]["N"])
        condition = {
            "expression": "version = :expected",
            "expressionValues": {":expected": {"N": str(stored)}},
            "consistentRead": True,
        }
        values = {"owner": mapping["attributeValues"]["owner"], "version": {"N": str(stored + 1)}}
    return {"action": "retry", "retryMapping": {"attributeValues": values, "condition": condition}}
"""

CLAIM = """mutation Claim($id: ID!, $owner: String!, $version: Int!, $policy: String!) {
  claimTally(id: $id, owner: $owner, version: $version, policy: $policy) { id owner version }
}"""

# A new data source role answers these until IAM has propagated it to every AppSync host.
_PROPAGATION_HINTS = (
    "not authorized",
    "AccessDenied",
    "Unable to assume role",
    "The security token included in the request is invalid",
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_left(ctx, cap_s, floor_s=20.0):
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _make_role(ctx, iam, principal, policy=None):
    name = ctx.unique_name("sim2real-xsvc-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
    return arn


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, role_arn):
    """Create the handler, retrying while the new execution role is not yet assumable."""
    name = ctx.unique_name("sim2real-xsvc-fn-")[:64]
    deadline = time.monotonic() + _wait_left(ctx, 120.0)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip(HANDLER_PY)},
                Timeout=10,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _make_table(ctx, ddb):
    name = ctx.unique_name("sim2real-xsvc-tally-")
    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, arn


def _make_api(ctx, appsync):
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real tally caller")["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _wait_left(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            break
        assert status["status"] != "FAILED", f"schema creation failed: {status!r}"
        assert time.monotonic() < deadline, f"schema never became active: {status!r}"
        time.sleep(2)
    return api_id, ctx.endpoint_url(api["uris"]["GRAPHQL"]), key


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _graphql(ctx, url, key, query, variables):
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST", headers={"content-type": "application/json", "x-api-key": key}
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _graphql_once_authorized(ctx, url, key, query, variables):
    """Send one operation, re-sending only while the data source role is still propagating."""
    deadline = time.monotonic() + _wait_left(ctx, 90.0)
    for attempt in range(10):
        status, body = _graphql(ctx, url, key, query, variables)
        messages = " ".join(e.get("message", "") for e in body.get("errors") or [])
        if not any(h in messages for h in _PROPAGATION_HINTS):
            return status, body
        if attempt == 9 or time.monotonic() > deadline:
            return status, body
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    return status, body


def _stored(ddb, table, row):
    return ddb.get_item(TableName=table, Key={"id": {"S": row}}, ConsistentRead=True).get("Item")


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """When a Custom handler's retry fails its condition again, AppSync falls back to Reject:
    the mutation errors with ConditionalCheckFailedException and the stored item is untouched.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")

    table, table_arn = _make_table(ctx, ddb)
    handler_role = _make_role(ctx, iam, "lambda.amazonaws.com")
    handler_arn = _make_function(ctx, lam, handler_role)
    source_role = _make_role(
        ctx,
        iam,
        "appsync.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"], "Resource": table_arn},
                {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": handler_arn},
            ],
        },
    )

    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(
        apiId=api_id,
        name="TallyTable",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=source_role,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="claimTally",
        dataSourceName="TallyTable",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER_JS.replace("__HANDLER_ARN__", handler_arn),
    )

    row = ctx.unique_name("tally-")
    seeded = {"id": {"S": row}, "owner": {"S": "keeper"}, "version": {"N": "4"}}
    ddb.put_item(TableName=table, Item=seeded)

    status, body = _graphql_once_authorized(
        ctx, url, key, CLAIM, {"id": row, "owner": "intruder", "version": 1, "policy": "stale"}
    )
    errors = body.get("errors") or []
    assert status == 200 and len(errors) == 1, (
        f"a retry that fails its condition again must return one error: HTTP {status}, body {body!r}"
    )
    # The message carries DynamoDB's text, then a request id and client details; grade the text.
    refusal = (errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0])
    assert refusal == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"the failed retry surfaced {refusal!r}, body {body!r}"
    )
    assert (body.get("data") or {}).get("claimTally") is None, (
        f"a rejected mutation still returned data: {body.get('data')!r}"
    )
    after_reject = _stored(ddb, table, row)
    assert after_reject == seeded, (
        f"the rejected retry changed the stored item: {after_reject!r}, expected {seeded!r}"
    )

    status, body = _graphql_once_authorized(
        ctx, url, key, CLAIM, {"id": row, "owner": "intruder", "version": 1, "policy": "fresh"}
    )
    assert status == 200 and not body.get("errors"), (
        f"the same stale write with a re-based retry must succeed: HTTP {status}, body {body!r}"
    )
    assert body["data"]["claimTally"] == {"id": row, "owner": "intruder", "version": 5}, (
        f"the re-based retry returned {body['data']['claimTally']!r}, expected version 5"
    )
    after_retry = _stored(ddb, table, row)
    assert after_retry == {"id": {"S": row}, "owner": {"S": "intruder"}, "version": {"N": "5"}}, (
        f"DynamoDB holds {after_retry!r} after the re-based retry, expected owner intruder at version 5"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)