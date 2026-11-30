"""appsync-get-item-projection-limits-returned-attributes."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-get-item-projection-limits-returned-attributes"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query {
  everything(pk: ID!): [String]
  narrowed(pk: ID!): [String]
}
schema { query: Query }
"""
_QUERY = "query Q($k: ID!) { everything(pk: $k) narrowed(pk: $k) }"

# Each field reports the attributes the GetItem answer carried as name=value pairs.
_PAIRS = """
function pairs(item) {
  if (!item) { return null; }
  return Object.keys(item).map((name) => name + '=' + item[name]);
}
"""
_WITHOUT_PROJECTION = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ pk: ctx.args.pk }), consistentRead: true };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return pairs(ctx.result);
}
""" + _PAIRS
_WITH_PROJECTION = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'GetItem',
    key: util.dynamodb.toMapValues({ pk: ctx.args.pk }),
    consistentRead: true,
    projection: { expression: '#st, title', expressionNames: { '#st': 'status' } },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return pairs(ctx.result);
}
""" + _PAIRS


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _schema_ready(ctx, appsync, api_id: str) -> None:
    """Wait for the schema build to finish; a FAILED build fails the check."""
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 180.0) - 60.0))
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert state["status"] != "FAILED", f"schema build failed: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema build stuck at {state['status']!r}"
        time.sleep(2)


def _role_not_ready(error: dict) -> bool:
    """A GraphQL error AppSync answers while a just-created service role is not yet usable."""
    if error.get("errorType") in {"Unauthorized", "UnauthorizedException", "DynamoDB:AccessDeniedException"}:
        return True
    # Credentials of a role IAM has not finished propagating are refused as an invalid token.
    return "security token included in the request is invalid" in error.get("message", "")


def _post(ctx, url: str, api_key: str, pk: str) -> dict:
    resp = requests.post(
        ctx.endpoint_url(url),
        json={"query": _QUERY, "variables": {"k": pk}},
        headers={"x-api-key": api_key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _query_once_role_works(ctx, url: str, api_key: str, pk: str) -> dict:
    """The first query, repeated while AppSync cannot yet assume the newly made role."""
    pause = 2.0
    body: dict = {}
    for _ in range(9):
        body = _post(ctx, url, api_key, pk)
        if not any(_role_not_ready(e) for e in body.get("errors") or []):
            return body
        if (ctx.time_left() or 300.0) < pause + 60.0:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return body


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A GetItem resolver with no projection returns every stored attribute, while one with a
    projection returns only the attributes it names, a reserved word reached through
    expressionNames; the stored item keeps all its attributes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-getitem.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-projections.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-proj-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    stored = {
        "pk": {"S": "note-1"},
        "title": {"S": "quarterly plan"},
        "body": {"S": "first draft"},
        "status": {"S": "open"},
    }
    ddb.put_item(TableName=table, Item=stored)

    role = ctx.unique_name("sim2real-xsvc-proj-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-one-item",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}],
            }
        ),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-proj-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = ctx.unique_name("sim2real_proj_ds_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException")
    )
    for field, code in (("everything", _WITHOUT_PROJECTION), ("narrowed", _WITH_PROJECTION)):
        appsync.create_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName=field,
            dataSourceName=source,
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=code,
        )
        ctx.on_cleanup(
            _teardown(
                lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
                "NotFoundException",
            )
        )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real projection")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException")
    )
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"

    body = _query_once_role_works(ctx, uris["GRAPHQL"], api_key, "note-1")
    assert not body.get("errors"), f"the query reported errors: {body.get('errors')!r}"
    data = body.get("data") or {}

    everything = data.get("everything")
    assert isinstance(everything, list), f"the unprojected read returned {everything!r}"
    expected_all = {"pk=note-1", "title=quarterly plan", "body=first draft", "status=open"}
    assert set(everything) == expected_all and len(everything) == 4, (
        f"a GetItem with no projection returned {sorted(everything)!r}, expected {sorted(expected_all)!r}"
    )

    narrowed = data.get("narrowed")
    assert isinstance(narrowed, list), f"the projected read returned {narrowed!r}"
    expected_some = {"title=quarterly plan", "status=open"}
    assert set(narrowed) == expected_some and len(narrowed) == 2, (
        f"a GetItem projecting status and title returned {sorted(narrowed)!r}, "
        f"expected {sorted(expected_some)!r}"
    )

    raw = ddb.get_item(TableName=table, Key={"pk": {"S": "note-1"}}, ConsistentRead=True).get("Item")
    assert raw == stored, f"the stored item changed after the projected read: {raw!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
