"""appsync-js-scan-filter-placeholder-without-expression-values-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-scan-filter-placeholder-without-expression-values-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Parcel { tracking: String! depot: String }
type Query {
  parcelsAtDepot(depot: String!): [Parcel]
  parcelsAtDepotUnbound: [Parcel]
}
schema { query: Query }
"""

_RESPONSE = """
export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.items;
}
"""

BOUND = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'Scan',
    consistentRead: true,
    filter: {
      expression: '#d = :depot',
      expressionNames: { '#d': 'depot' },
      expressionValues: util.dynamodb.toMapValues({ ':depot': ctx.args.depot }),
    },
  };
}
""" + _RESPONSE

UNBOUND = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'Scan',
    consistentRead: true,
    filter: {
      expression: '#d = :depot',
      expressionNames: { '#d': 'depot' },
    },
  };
}
""" + _RESPONSE

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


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


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        unchecked = ssl.create_default_context()
        unchecked.check_hostname = False
        unchecked.verify_mode = ssl.CERT_NONE
        return unchecked
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _graphql(ctx, url: str, api_key: str, document: str) -> dict:
    """The decoded GraphQL answer to ``document``, sent with the API key."""
    req = urllib.request.Request(
        url, method="POST", data=json.dumps({"query": document}).encode(),
        headers={"content-type": "application/json", "x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raise AssertionError(
            f"GraphQL POST answered HTTP {exc.code}: {exc.read()[:300]!r}") from exc


def _role_not_ready(body: dict) -> bool:
    """True while AppSync cannot yet use the data source role the check just created."""
    text = " ".join(str(e.get("message", "")) for e in body.get("errors") or [])
    return "assume" in text or "not authorized" in text or "security token" in text


def _dynamodb_reason(message: str) -> tuple:
    """DynamoDB's own text and the service and status AppSync appends before the request id."""
    text, sep, tail = message.partition(" (Service: ")
    assert sep, f"the error carries no DynamoDB service tail: {message!r}"
    return text, "Service: " + tail.partition(", Request ID: ")[0]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS Scan filter naming a value placeholder without expressionValues is refused by
    DynamoDB, while the same filter with the value bound returns only the matching items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-parcels-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "tracking", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "tracking", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-parcelrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="scan-parcels",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:Scan"], "Resource": table_arn}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="scan-parcels"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-parcelapi-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    end = time.monotonic() + min(120.0, ctx.time_left())
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > end:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    appsync.create_data_source(
        apiId=api_id, name="parcels", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, code in (("parcelsAtDepot", BOUND), ("parcelsAtDepotUnbound", UNBOUND)):
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="parcels", runtime=RUNTIME, code=code)

    stock = [("p-10", "north"), ("p-11", "south"), ("p-12", "north"), ("p-13", "east")]
    for tracking, depot in stock:
        ddb.put_item(TableName=table, Item={"tracking": {"S": tracking}, "depot": {"S": depot}})
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The first request through the new role repeats, a bounded number of times, while it settles.
    pause = 1.0
    for _ in range(10):
        bound = _graphql(ctx, url, api_key,
                         '{ parcelsAtDepot(depot: "north") { tracking depot } }')
        if not _role_not_ready(bound) or ctx.time_left() < 60:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    assert not bound.get("errors"), f"the bound filter was refused: {bound!r}"
    rows = sorted((p["tracking"], p["depot"]) for p in bound["data"]["parcelsAtDepot"])
    north = [p for p in stock if p[1] == "north"]
    assert rows == north, f"the bound filter returned {rows!r}, expected {north!r}"

    unbound = _graphql(ctx, url, api_key, "{ parcelsAtDepotUnbound { tracking depot } }")
    errors = unbound.get("errors") or []
    assert len(errors) == 1, f"the unbound filter placeholder must carry one error: {unbound!r}"
    got = (errors[0].get("errorType"), *_dynamodb_reason(errors[0].get("message") or ""))
    want = ("DynamoDB:DynamoDbException",
            "Invalid FilterExpression: An expression attribute value used in expression "
            "is not defined; attribute value: :depot",
            "Service: DynamoDb, Status Code: 400")
    assert got == want, f"the unbound filter placeholder was refused as {got!r}, expected {want!r}"
    assert (unbound.get("data") or {}).get("parcelsAtDepotUnbound") is None, (
        f"the refused Scan still returned parcels: {unbound!r}")

    south = _graphql(ctx, url, api_key, '{ parcelsAtDepot(depot: "south") { tracking depot } }')
    assert south == {"data": {"parcelsAtDepot": [{"tracking": "p-11", "depot": "south"}]}}, (
        f"the bound filter for south after the refusal answered {south!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
