"""appsync-vtl-transact-get-mistyped-key-cancels-whole-read-rejected."""
from __future__ import annotations

import json
import time
from typing import Any

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-get-mistyped-key-cancels-whole-read-rejected"
GROUP = "resolver-data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query {
  seats(rows: [String!]!, oddRow: Int!): AWSJSON
}
schema { query: Query }
"""

# Each row becomes a string key, except the one at index oddRow (-1 for none), sent as a number.
REQUEST = """{
  "version": "2018-05-29",
  "operation": "TransactGetItems",
  "transactItems": [
  #foreach($row in $ctx.args.rows)
    #if($foreach.index == $ctx.args.oddRow)
    { "table": "%s", "key": { "row": { "N": "7" } } }#if($foreach.hasNext),#end
    #else
    { "table": "%s", "key": { "row": $util.dynamodb.toDynamoDBJson($row) } }#if($foreach.hasNext),#end
    #end
  #end
  ]
}"""

# A failed read is reported beside its result, so the field still shows items and reasons.
RESPONSE = """#if($ctx.error)
  $util.appendError($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""


def _guarded(undo, *missing: str):
    """A cleanup that treats the listed not-found codes as already deleted and raises the rest."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _drop_role(iam, name: str, policy: str) -> None:
    _guarded(lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy), "NoSuchEntity")()
    iam.delete_role(RoleName=name)


def _post(ctx, url: str, key: str, rows: list, odd: int) -> dict:
    """POST one seats query with the API key; the decoded GraphQL body."""
    doc = {"query": "query($r: [String!]!, $o: Int!) { seats(rows: $r, oddRow: $o) }",
           "variables": {"r": rows, "o": odd}}
    resp = requests.post(ctx.endpoint_url(url), json=doc, headers={"x-api-key": key},
                         verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"GraphQL POST answered {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _role_not_ready(body: dict) -> bool:
    """True when AppSync could not yet assume the data source role, which IAM propagation explains."""
    return any(e.get("errorType") == "Unauthorized"
               and (e.get("message") or "").startswith("Unable to assume role")
               for e in body.get("errors") or [])


def _query(ctx, *args) -> dict:
    """``_post`` retried, a bounded number of times, only while the new role is not yet assumable."""
    body: dict = {}
    for attempt in range(8):
        body = _post(ctx, *args)
        if not _role_not_ready(body):
            return body
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"AppSync still could not assume the data source role: {body!r}")

@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx: Any) -> None:
    """One VTL TransactGetItems item whose key has the wrong type cancels the whole read: no item
    comes back, not even those that exist, and the reasons name that item's position.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-get-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-tgall-")
    role = ctx.unique_name("sim2real-xsvc-tgall-")[:64]
    policy = "read-seats"

    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "row", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "row", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    seats = {"A": 12, "B": 14, "C": 9}
    for row, count in seats.items():
        ddb.put_item(TableName=table, Item={"row": {"S": row}, "free": {"N": str(count)}})

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                     "Principal": {"Service": "appsync.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-tgall-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_guarded(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + 90
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if status in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "SUCCESS", f"schema creation ended {status!r}, expected 'SUCCESS'"
    appsync.create_data_source(apiId=api_id, name="seats", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="seats", dataSourceName="seats",
                            kind="UNIT", requestMappingTemplate=REQUEST % (table, table),
                            responseMappingTemplate=RESPONSE)
    url = api["uris"]["GRAPHQL"]

    rows = ["C", "A", "B"]
    expected = [{"row": r, "free": seats[r]} for r in rows]
    whole = _query(ctx, url, key, rows, -1)
    assert not whole.get("errors"), f"the well-typed read failed: {whole!r}"
    got = json.loads(whole["data"]["seats"])["items"]
    assert got == expected, f"the well-typed read returned {got!r}, expected {expected!r}"

    refused = _query(ctx, url, key, rows, 1)
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"the read with a mistyped key carried {len(errors)} errors: {refused!r}"
    kind, message = errors[0].get("errorType"), errors[0].get("message") or ""
    assert kind == "DynamoDB:TransactionCanceledException", f"the mistyped read failed as {kind!r}"
    # The message ends with a request id no API returns, so it is matched around that id.
    head = ("Transaction cancelled, please refer cancellation reasons for specific reasons "
            "[None, ValidationError, None] (Service: DynamoDb, Status Code: 400, Request ID: ")
    assert message.startswith(head) and message.endswith(")"), f"the cancellation said {message!r}"
    result = json.loads(refused["data"]["seats"])
    assert result["items"] is None, f"the cancelled read still returned items {result['items']!r}"
    none = {"type": "None", "message": "None"}
    reasons = [none, {"type": "ValidationError", "message": "The provided key element does not match the schema"},
               none]
    assert result["cancellationReasons"] == reasons, (
        f"the cancellation reasons were {result['cancellationReasons']!r}, expected {reasons!r}")

    again = _query(ctx, url, key, rows[::-1], -1)
    assert not again.get("errors"), f"the well-typed read failed after the cancelled one: {again!r}"
    back = json.loads(again["data"]["seats"])
    assert back == {"items": expected[::-1], "cancellationReasons": None}, (
        f"the well-typed read afterwards returned {back!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
