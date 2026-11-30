"""pipeline-function-put-item-written-item-reaches-function-response."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-function-put-item-written-item-reaches-function-response"
GROUP = "dynamodb-pipeline"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Saved {
  id: ID!
  body: String
  rank: Int
  token: String
  attributes: [String]
}
type Query { ping: String }
type Mutation { save(id: ID!, body: String!, rank: Int!): Saved }
schema { query: Query mutation: Mutation }
"""

_SAVE = "mutation S($i: ID!, $b: String!, $r: Int!) { save(id: $i, body: $b, rank: $r) { id body rank token attributes } }"

# The function mints `token` itself, so only the item DynamoDB stored can carry it back.
_FUNCTION_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk: ctx.args.id }),
    attributeValues: util.dynamodb.toMapValues({
      body: ctx.args.body,
      rank: ctx.args.rank,
      token: util.autoId(),
    }),
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  const item = ctx.result;
  return {
    id: item.pk,
    body: item.body,
    rank: item.rank,
    token: item.token,
    attributes: Object.keys(item).sort(),
  };
}
"""

_PIPELINE_CODE = """export function request(ctx) {
  return {};
}

export function response(ctx) {
  return ctx.prev.result;
}
"""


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


def _budget(ctx, cap: float) -> float:
    """Seconds a wait may take: ``cap``, held under what the runner has left, never below 5 s."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 30.0))


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="put-into-table")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _schema_ready(ctx, appsync, api_id: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"the schema did not build: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the schema build was still {state['status']!r} at the deadline")
        time.sleep(2)


def _post(ctx, url: str, api_key: str, variables: dict) -> dict:
    target, headers = ctx.endpoint_route(url)
    reply = requests.post(
        target,
        json={"query": _SAVE, "variables": variables},
        headers={"x-api-key": api_key, **headers},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _role_not_ready(body: dict) -> bool:
    """True for the answers AppSync gives while its new service role is not yet usable."""
    for err in body.get("errors") or []:
        kind = err.get("errorType") or ""
        text = err.get("message") or ""
        if kind == "Unauthorized" and "assume role" in text:
            return True
        if kind.startswith("DynamoDB:") and ("security token" in text or "not authorized" in text):
            return True
    return False


def _save_once_role_works(ctx, url: str, api_key: str, variables: dict) -> dict:
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause = 2.0
    for _ in range(10):
        body = _post(ctx, url, api_key, variables)
        if not _role_not_ready(body) or time.monotonic() > deadline:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A pipeline function's PutItem writes the item to DynamoDB, and its response handler
    receives the stored item as ctx.result, value minted inside the request included.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-putitem.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-pfput-")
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

    role = ctx.unique_name("sim2real-xsvc-pfput-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="put-into-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-pfput-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = "notes_" + ctx.unique_name("t").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
    ))
    function_id = appsync.create_function(
        apiId=api_id,
        name="storeNote",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_FUNCTION_CODE,
    )["functionConfiguration"]["functionId"]
    ctx.on_cleanup(_teardown(
        lambda fid=function_id: appsync.delete_function(apiId=api_id, functionId=fid),
        "NotFoundException",
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="save",
        kind="PIPELINE",
        pipelineConfig={"functions": [function_id]},
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_PIPELINE_CODE,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="save"),
        "NotFoundException",
    ))
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real pipeline put")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"
    ))
    url = (api.get("uris") or {}).get("GRAPHQL")
    assert url, f"the API published no GRAPHQL address: {api.get('uris')!r}"

    note_id = ctx.unique_name("note-")
    body = _save_once_role_works(ctx, url, api_key, {"i": note_id, "b": "first draft", "r": 42})
    assert not body.get("errors"), f"the mutation reported errors: {body.get('errors')!r}"
    saved = (body.get("data") or {}).get("save")
    assert isinstance(saved, dict), f"the mutation returned no object: {body!r}"

    stored = ddb.get_item(TableName=table, Key={"pk": {"S": note_id}}, ConsistentRead=True).get("Item")
    assert stored is not None, f"no item {note_id!r} was written to the table"
    assert set(stored) == {"pk", "body", "rank", "token"}, f"the stored item holds {sorted(stored)!r}"
    assert stored["body"] == {"S": "first draft"}, f"stored body is {stored['body']!r}"
    assert stored["rank"] == {"N": "42"}, f"stored rank is {stored['rank']!r}, expected the number 42"
    minted = stored["token"].get("S")
    assert minted and len(minted) == 36, f"the stored token is {stored['token']!r}, expected an id"

    assert saved["id"] == note_id, f"ctx.result carried key {saved['id']!r}, expected {note_id!r}"
    assert saved["body"] == "first draft", f"ctx.result carried body {saved['body']!r}"
    assert saved["rank"] == 42, f"ctx.result carried rank {saved['rank']!r}, expected the Int 42"
    assert saved["token"] == minted, (
        f"ctx.result carried token {saved['token']!r}, not the one DynamoDB stored"
    )
    assert saved["attributes"] == ["body", "pk", "rank", "token"], (
        f"ctx.result held attributes {saved['attributes']!r}, expected the whole stored item"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
