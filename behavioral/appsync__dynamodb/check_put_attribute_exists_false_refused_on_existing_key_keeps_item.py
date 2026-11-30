"""put-attribute-exists-false-refused-on-existing-key-keeps-item."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attribute-exists-false-refused-on-existing-key-keeps-item"
GROUP = "condition-handling"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Badge { id: ID! holder: String tier: Int }
type Query { badgeProbe: String }
type Mutation { issueBadge(id: ID!, holder: String!, tier: Int!): Badge }
schema { query: Query mutation: Mutation }
"""

RESOLVER_JS = """import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  const { id, holder, tier } = ctx.args;
  return ddb.put({ key: { id }, item: { holder, tier }, condition: { id: { attributeExists: false } } });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

ISSUE = """mutation Issue($id: ID!, $holder: String!, $tier: Int!) {
  issueBadge(id: $id, holder: $holder, tier: $tier) { id holder tier }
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


def _make_table(ctx, ddb):
    name = ctx.unique_name("sim2real-xsvc-badge-")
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
    key = appsync.create_api_key(apiId=api_id, description="sim2real badge caller")["apiKey"]["id"]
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
    """A put conditioned on {id: {attributeExists: false}} creates a new key, is refused on an
    existing one with the stored item kept, and an identical re-put is treated as a success.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")

    table, table_arn = _make_table(ctx, ddb)
    source_role = _make_role(
        ctx,
        iam,
        "appsync.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"], "Resource": table_arn},
            ],
        },
    )

    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(
        apiId=api_id,
        name="BadgeTable",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=source_role,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="issueBadge",
        dataSourceName="BadgeTable",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER_JS,
    )

    row = ctx.unique_name("badge-")
    status, body = _graphql_once_authorized(ctx, url, key, ISSUE, {"id": row, "holder": "first", "tier": 1})
    assert status == 200 and not body.get("errors"), (
        f"the put on an absent key must create it: HTTP {status}, body {body!r}"
    )
    original = {"id": {"S": row}, "holder": {"S": "first"}, "tier": {"N": "1"}}
    created = _stored(ddb, table, row)
    assert created == original, f"DynamoDB holds {created!r} after the create, expected {original!r}"

    status, body = _graphql_once_authorized(ctx, url, key, ISSUE, {"id": row, "holder": "second", "tier": 2})
    errors = body.get("errors") or []
    assert status == 200 and len(errors) == 1, (
        f"a put on an existing key must return one error: HTTP {status}, body {body!r}"
    )
    # The message carries DynamoDB's text, then a request id and client details; grade the text.
    refusal = (errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0])
    assert refusal == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"the put on an existing key surfaced {refusal!r}, body {body!r}"
    )
    assert (body.get("data") or {}).get("issueBadge") is None, (
        f"a refused put still returned data: {body.get('data')!r}"
    )
    kept = _stored(ddb, table, row)
    assert kept == original, f"the refused put changed the stored item to {kept!r}"

    status, body = _graphql_once_authorized(ctx, url, key, ISSUE, {"id": row, "holder": "first", "tier": 1})
    assert status == 200 and not body.get("errors"), (
        f"re-putting the stored values must be treated as success: HTTP {status}, body {body!r}"
    )
    assert body["data"]["issueBadge"] == {"id": row, "holder": "first", "tier": 1}, (
        f"the identical re-put returned {body['data']['issueBadge']!r}"
    )

    other = ctx.unique_name("badge-")
    status, body = _graphql_once_authorized(ctx, url, key, ISSUE, {"id": other, "holder": "second", "tier": 2})
    assert status == 200 and not body.get("errors"), (
        f"the refused values must be accepted on a fresh key: HTTP {status}, body {body!r}"
    )
    fresh = _stored(ddb, table, other)
    assert fresh == {"id": {"S": other}, "holder": {"S": "second"}, "tier": {"N": "2"}}, (
        f"DynamoDB holds {fresh!r} for the fresh key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
