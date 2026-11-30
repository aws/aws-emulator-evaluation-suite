"""getitem-projection-through-expression-names-returns-only-those-attributes."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "getitem-projection-through-expression-names-returns-only-those-attributes"
GROUP = "projection"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query {
  whole(id: String!): AWSJSON
  narrowed(id: String!): AWSJSON
}
schema { query: Query }
"""

WHOLE = """{
  "version": "2018-05-29",
  "operation": "GetItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "consistentRead": true
}"""

# name and size are DynamoDB reserved words, so only placeholders can project them.
NARROWED = """{
  "version": "2018-05-29",
  "operation": "GetItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "consistentRead": true,
  "projection": {
    "expression": "#label, #extent",
    "expressionNames": { "#label": "name", "#extent": "size" }
  }
}"""

AS_JSON = (
    "#if($ctx.error)$util.error($ctx.error.message, $ctx.error.type)#end"
    "$util.toJson($ctx.result)"
)

WHOLE_DOC = "query W($id: String!) { whole(id: $id) }"
NARROWED_DOC = "query N($id: String!) { narrowed(id: $id) }"

_ROLE_LAG = ("Unauthorized", "is not authorized to perform", "Unable to assume role", "security token included")


def _wait_budget(ctx, cap: float) -> float:
    """Seconds a wait may take: at most ``cap``, inside what the runner leaves, never below 5."""
    left = ctx.time_left()
    return max(5.0, min(cap, (left if left is not None else cap) - 20.0))


def _gone(undo, *codes: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _ssl(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _gql(ctx, url: str, key: str, doc: str, variables: dict) -> dict:
    target, extra = ctx.endpoint_route(url)
    body = json.dumps({"query": doc, "variables": variables}).encode()
    req = urllib.request.Request(target, data=body, method="POST", headers=dict(extra))
    req.add_header("content-type", "application/json")
    req.add_header("x-api-key", key)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl(ctx.http_verify)) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read())


def _gql_after_role(ctx, url: str, key: str, doc: str, variables: dict) -> dict:
    """Send once the data source role is usable; only a role-propagation error is resent."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    pause = 2.0
    for _ in range(10):
        answer = _gql(ctx, url, key, doc, variables)
        text = " ".join(
            f"{e.get('errorType')} {e.get('message')}" for e in answer.get("errors") or []
        )
        if not any(marker in text for marker in _ROLE_LAG) or time.monotonic() > deadline:
            return answer
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    return answer



def _stack(ctx, actions: list[str], resolvers: list[tuple[str, str, str, str]]):
    """A table keyed on ``id``, a role granting ``actions`` on it, and an API-key GraphQL API."""
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-proj-")
    arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    role = ctx.unique_name("sim2real-xsvc-proj-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="table", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="table"), "NoSuchEntity")
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-proj-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            break
        assert state["status"] != "FAILED", f"schema was refused: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {state['status']!r} at the deadline"
        time.sleep(2)

    source = "tbl_" + ctx.unique_name("ds").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_gone(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
    ))
    for type_name, field, request, response in resolvers:
        appsync.create_resolver(
            apiId=api_id, typeName=type_name, fieldName=field, dataSourceName=source,
            requestMappingTemplate=request.replace("@TABLE@", table),
            responseMappingTemplate=response,
        )
        ctx.on_cleanup(_gone(
            lambda t=type_name, f=field: appsync.delete_resolver(
                apiId=api_id, typeName=t, fieldName=f
            ),
            "NotFoundException",
        ))
    return ddb, table, api["uris"]["GRAPHQL"], key


def _stored(ddb, table: str, item_id: str) -> dict:
    return ddb.get_item(
        TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True
    ).get("Item", {})

@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A GetItem resolver whose projection names attributes through expressionNames returns only
    those attributes, the key included only when named; without a projection the whole item returns.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-projections.html
    """
    ddb, table, url, key = _stack(
        ctx,
        ["dynamodb:GetItem"],
        [("Query", "whole", WHOLE, AS_JSON), ("Query", "narrowed", NARROWED, AS_JSON)],
    )
    item_id = ctx.unique_name("item")
    label, extent, hue = ctx.unique_name("n"), ctx.unique_name("s"), ctx.unique_name("h")
    ddb.put_item(TableName=table, Item={
        "id": {"S": item_id},
        "name": {"S": label},
        "size": {"S": extent},
        "colour": {"S": hue},
        "weight": {"N": "12"},
    })

    whole = _gql_after_role(ctx, url, key, WHOLE_DOC, {"id": item_id})
    assert not whole.get("errors"), f"the unprojected read was refused: {whole!r}"
    full = json.loads(whole["data"]["whole"])
    want_full = {"id": item_id, "name": label, "size": extent, "colour": hue, "weight": 12}
    assert full == want_full, f"without a projection the item read back as {full!r}, not {want_full!r}"

    narrowed = _gql_after_role(ctx, url, key, NARROWED_DOC, {"id": item_id})
    assert not narrowed.get("errors"), f"the projected read was refused: {narrowed!r}"
    picked = json.loads(narrowed["data"]["narrowed"])
    assert picked == {"name": label, "size": extent}, (
        f"a projection of #label, #extent returned {picked!r}; expected only name and size"
    )

    raw = _stored(ddb, table, item_id)
    assert raw["colour"] == {"S": hue} and raw["weight"] == {"N": "12"}, (
        f"the unprojected attributes must still be stored; the table holds {raw!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
