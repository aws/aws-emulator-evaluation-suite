"""appsync-pipeline-function-put-item-writes-the-typed-item."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-pipeline-function-put-item-writes-the-typed-item"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Card { pk: ID! label: String priority: Int }
type Query { ping: String }
type Mutation { saveCard(pk: ID!, label: String!, priority: Int!): Card }
schema { query: Query mutation: Mutation }
"""
_MUTATION = (
    "mutation S($k: ID!, $l: String!, $p: Int!) "
    "{ saveCard(pk: $k, label: $l, priority: $p) { pk label priority } }"
)
_FUNCTION_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const { pk, label, priority } = ctx.args;
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk }),
    attributeValues: util.dynamodb.toMapValues({ label, priority }),
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""
# The pipeline resolver around the function only hands its result back.
_PIPELINE_CODE = """export function request(ctx) { return {}; }
export function response(ctx) { return ctx.prev.result; }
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


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _await_schema(ctx, appsync, api_id: str) -> None:
    """Poll the schema build until it succeeds; a FAILED build fails the check."""
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 180.0) - 60.0))
    while True:
        got = appsync.get_schema_creation_status(apiId=api_id)
        if got["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert got["status"] != "FAILED", f"schema build failed: {got.get('details')!r}"
        assert time.monotonic() < deadline, f"schema build still {got['status']!r}"
        time.sleep(2)


def _role_not_ready(error: dict) -> bool:
    """A GraphQL error AppSync answers while a just-created service role is not yet usable."""
    if error.get("errorType") in {"Unauthorized", "UnauthorizedException", "DynamoDB:AccessDeniedException"}:
        return True
    # Credentials of a role IAM has not finished propagating are refused as an invalid token.
    return "security token included in the request is invalid" in error.get("message", "")


def _save(ctx, url: str, api_key: str, pk: str, label: str, priority: int) -> dict:
    resp = requests.post(
        ctx.endpoint_url(url),
        json={"query": _MUTATION, "variables": {"k": pk, "l": label, "p": priority}},
        headers={"x-api-key": api_key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _save_when_role_usable(ctx, url: str, api_key: str, pk: str, label: str, priority: int) -> dict:
    """The first mutation, sent again while AppSync cannot yet use the role it was just given."""
    pause = 2.0
    body: dict = {}
    for _ in range(9):
        body = _save(ctx, url, api_key, pk, label, priority)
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
    """A pipeline function whose request handler sets operation PutItem writes the item to its
    DynamoDB data source with typed attributes, and a second save of the same key replaces it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-putitem.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/pipeline-resolvers-js.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-fnput-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-fnput-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "appsync.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="write-cards",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
            }
        ),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-fnput-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _await_schema(ctx, appsync, api_id)

    source = ctx.unique_name("sim2real_fnput_ds_").replace("-", "_")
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
    function_id = appsync.create_function(
        apiId=api_id,
        name="putCard",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_FUNCTION_CODE,
    )["functionConfiguration"]["functionId"]
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_function(apiId=api_id, functionId=function_id), "NotFoundException"
        )
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="saveCard",
        kind="PIPELINE",
        pipelineConfig={"functions": [function_id]},
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_PIPELINE_CODE,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="saveCard"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real pipeline put")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException")
    )
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    first = _save_when_role_usable(ctx, url, api_key, "card-7", "triage", 3)
    assert not first.get("errors"), f"the first save reported errors: {first.get('errors')!r}"
    echoed = (first.get("data") or {}).get("saveCard")
    assert echoed == {"pk": "card-7", "label": "triage", "priority": 3}, (
        f"the first save returned {echoed!r}"
    )
    stored = ddb.get_item(TableName=table, Key={"pk": {"S": "card-7"}}, ConsistentRead=True).get("Item")
    assert stored == {"pk": {"S": "card-7"}, "label": {"S": "triage"}, "priority": {"N": "3"}}, (
        f"after the first save the table holds {stored!r}"
    )

    second = _save(ctx, url, api_key, "card-7", "shipped", 11)
    assert not second.get("errors"), f"the second save reported errors: {second.get('errors')!r}"
    replaced = ddb.get_item(TableName=table, Key={"pk": {"S": "card-7"}}, ConsistentRead=True).get("Item")
    assert replaced == {"pk": {"S": "card-7"}, "label": {"S": "shipped"}, "priority": {"N": "11"}}, (
        f"after the second save the table holds {replaced!r}"
    )
    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 1, f"two saves of one key left {count} items in the table"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
