"""appsync-vtl-create-task-auto-id-item-lands-in-dynamodb."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-create-task-auto-id-item-lands-in-dynamodb"
GROUP = "vtl-dynamodb-putitem"
SERVICES = ["appsync", "dynamodb"]

ACTIONS = ["dynamodb:PutItem"]

SDL = """
type Task { id: ID! name: String! description: String }
type Query { noop: String }
type Mutation { createTask(name: String!, description: String): Task }
schema { query: Query mutation: Mutation }
"""

# The key is minted by the resolver, never supplied by the caller.
REQUEST_TEMPLATE = """{
  "version": "2018-05-29",
  "operation": "PutItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($util.autoId()) },
  "attributeValues": $util.dynamodb.toMapValuesJson($ctx.args)
}"""

RESPONSE_TEMPLATE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

CREATE = ("mutation($n: String!, $d: String) "
          "{ createTask(name: $n, description: $d) { id name description } }")

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _gone(fn, *codes: str):
    """Run a delete; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _deadline(ctx, cap_s: float) -> float:
    return time.monotonic() + max(15.0, min(cap_s, (ctx.time_left() or 300.0) - 60.0))


def _make_table(ctx, ddb) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-task-")
    made = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_gone(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, made["TableDescription"]["TableArn"]


def _make_role(ctx, iam, table_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-task-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ACTIONS, "Resource": [table_arn]}]}
    iam.put_role_policy(RoleName=name, PolicyName="table-access", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="table-access"), "NoSuchEntity"))
    return arn


def _make_api(ctx, appsync) -> tuple[str, str, str]:
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-task-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    stop = _deadline(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < stop, f"schema creation never finished: {status!r}"
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    return api_id, api["uris"]["GRAPHQL"], key


def _tls(verify: Any) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, key: str, query: str, variables: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        ctx.endpoint_url(url), method="POST",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"content-type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def _settled(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    """Send until the API key and the data-source role are usable, at most 10 tries."""
    stop = _deadline(ctx, 120.0)
    pause = 1.0
    for _ in range(10):
        status, body = _post(ctx, url, key, query, variables)
        errors = body.get("errors") or []
        kinds = {e.get("errorType") or "" for e in errors}
        # A fresh role is refused ("Unable to assume role", or its first session token rejected)
        # until IAM has propagated it.
        stale_token = any((e.get("message") or "").startswith(
            "The security token included in the request is invalid") for e in errors)
        warming = (status == 401 or stale_token
                   or bool(kinds & {"Unauthorized", "DynamoDB:AccessDeniedException"}))
        if not warming or time.monotonic() > stop:
            assert status == 200, f"GraphQL answered HTTP {status}: {body!r}"
            return body
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"the API never became usable; last answer {status} {body!r}")


def _all_items(ddb, table: str) -> list[dict]:
    items, start = [], None
    while True:
        page = ddb.scan(TableName=table, ConsistentRead=True,
                        **({"ExclusiveStartKey": start} if start else {}))
        items.extend(page["Items"])
        start = page.get("LastEvaluatedKey")
        if not start:
            return items


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Each createTask mutation through a VTL PutItem resolver inserts one new item into the table,
    keyed by the id the resolver minted and returned, holding exactly the mutation's arguments.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-putitem.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(
        apiId=api_id, name="tasks", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="createTask", dataSourceName="tasks",
        requestMappingTemplate=REQUEST_TEMPLATE, responseMappingTemplate=RESPONSE_TEMPLATE)

    sent = [{"n": "water the plants", "d": "the ones on the balcony"}, {"n": "water the plants", "d": None}]
    made = []
    for variables in sent:
        body = _settled(ctx, url, key, CREATE, variables)
        assert not body.get("errors"), f"createTask was refused: {body!r}"
        made.append(body["data"]["createTask"])

    ids = [task["id"] for task in made]
    assert all(UUID.fullmatch(i or "") for i in ids), f"the minted ids are not UUIDs: {ids!r}"
    assert ids[0] != ids[1], "two identical createTask calls returned the same id"
    for task, variables in zip(made, sent):
        assert (task["name"], task["description"]) == (variables["n"], variables["d"]), (
            f"createTask returned {task!r} for arguments {variables!r}")

    rows = {row["id"]["S"]: row for row in _all_items(ddb, table)}
    assert set(rows) == set(ids), (
        f"the table holds {len(rows)} item(s) whose ids match the returned ones: "
        f"{sorted(i in rows for i in ids)!r}; expected exactly the two created")
    assert rows[ids[0]] == {"id": {"S": ids[0]}, "name": {"S": sent[0]["n"]},
                            "description": {"S": sent[0]["d"]}}, (
        f"the first task is stored as {rows[ids[0]]!r}")
    assert rows[ids[1]] == {"id": {"S": ids[1]}, "name": {"S": sent[1]["n"]},
                            "description": {"NULL": True}}, (
        f"the second task, sent with a null description, is stored as {rows[ids[1]]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
