"""appsync-get-item-projection-without-expression-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-get-item-projection-without-expression-rejected"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """type Card {
  pk: ID
  title: String
  note: String
}
type Query {
  card(pk: ID!, bare: Boolean!): Card
}
schema {
  query: Query
}
"""
_CARD = "query C($pk: ID!, $bare: Boolean!) { card(pk: $pk, bare: $bare) { pk title note } }"
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const projection = { expressionNames: { '#t': 'title' } };
  if (!ctx.args.bare) {
    projection.expression = 'pk, #t';
  }
  return {
    operation: 'GetItem',
    key: util.dynamodb.toMapValues({ pk: ctx.args.pk }),
    consistentRead: true,
    projection: projection,
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap: float) -> float:
    """Seconds a wait may take: what the run has left less a margin, never below a floor."""
    left = ctx.time_left()
    return min(cap, max(15.0, (left if left is not None else cap) - 45.0))


def _drop_table(ddb, name: str, budget: float) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": max(1, int(budget / 2))}
    )


def _drop_role(iam, name: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="item-reads"),
        lambda: iam.delete_role(RoleName=name),
    ):
        _teardown(undo, "NoSuchEntity")()


def _schema_ready(ctx, appsync, api_id: str) -> None:
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"the schema build failed: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the schema build is still {state['status']!r}")
        time.sleep(2)


def _card(ctx, url: str, key: str, pk: str, bare: bool) -> dict:
    resp = requests.post(
        url,
        json={"query": _CARD, "variables": {"pk": pk, "bare": bare}},
        headers={"x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]}"
    return resp.json()


def _card_once_role_usable(ctx, url: str, key: str, pk: str) -> dict:
    """The first projected read, repeated while AppSync cannot yet assume the newly created role."""
    pause = 2.0
    for _ in range(8):
        body = _card(ctx, url, key, pk, False)
        errs = body.get("errors") or []
        if not any("not authorized" in (e.get("message") or "").lower() for e in errs) and not any(
            e.get("errorType") == "Unauthorized" for e in errs
        ):
            return body
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return body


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
    """A GetItem resolver projection must carry its expression: with it the read returns only the
    projected attributes, and the same projection without it is refused and returns no item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-projections.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-getitem.html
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
    ctx.on_cleanup(
        _teardown(lambda: _drop_table(ddb, table, _wait_budget(ctx, 120.0)), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    stored = {"pk": {"S": "card-7"}, "title": {"S": "harbor"}, "note": {"S": "kept out of projections"}}
    ddb.put_item(TableName=table, Item=stored)

    role = ctx.unique_name("sim2real-xsvc-proj-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="item-reads",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}],
            }
        ),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-proj-"), authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = ctx.unique_name("sim2real_xsvc_proj_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="card",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="card"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id, description="projection reads")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    assert "GRAPHQL" in api["uris"], f"the API published no GRAPHQL address: {sorted(api['uris'])!r}"
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    shaped = _card_once_role_usable(ctx, url, key, "card-7")
    assert not shaped.get("errors"), f"the projected read answered errors: {shaped.get('errors')!r}"
    assert shaped["data"] == {"card": {"pk": "card-7", "title": "harbor", "note": None}}, (
        f"the projection 'pk, #t' should return only pk and title: got {shaped['data']!r}"
    )

    bare = _card(ctx, url, key, "card-7", True)
    assert bare.get("data") == {"card": None}, f"the refused read still returned data {bare.get('data')!r}"
    errors = bare.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for a projection with no expression, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    expected = ("Code", "Expression block '$[projection]' requires an expression")
    assert got == expected, f"a projection with no expression: expected {expected!r}, got {got!r}"

    kept = ddb.get_item(TableName=table, Key={"pk": {"S": "card-7"}}, ConsistentRead=True).get("Item")
    assert kept == stored, f"the stored item changed to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
