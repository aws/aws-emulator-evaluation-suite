"""appsync-js-transact-write-two-actions-on-one-item-rejected-writes-nothing."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-write-two-actions-on-one-item-rejected-writes-nothing"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

SCHEMA = """
type Query { unused: Int }
type Mutation { stampPair(first: ID!, second: ID!, stamp: String!): Int }
schema { query: Query mutation: Mutation }
"""

PAIR_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const { first, second, stamp } = ctx.args;
  return {
    operation: 'TransactWriteItems',
    transactItems: [first, second].map((ticket) => ({
      table: '__TABLE__',
      operation: 'PutItem',
      key: util.dynamodb.toMapValues({ ticket }),
      attributeValues: util.dynamodb.toMapValues({ stamp }),
    })),
  };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.keys.length;
}
"""

STAMP = "mutation S($a: ID!, $b: ID!, $s: String!) { stampPair(first: $a, second: $b, stamp: $s) }"

REFUSED_TYPE = "DynamoDB:DynamoDbException"
REFUSED_HEAD = "Transaction request cannot include multiple operations on one item"
REFUSED_ORIGIN = "Service: DynamoDb, Status Code: 400"


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    return time.monotonic() + span


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url, key, query, variables):
    """POST one GraphQL operation with the API key; return the decoded body."""
    payload = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return {"http_status": exc.code, "raw": exc.read().decode(errors="replace")[:400]}


def _role_settling(body):
    """True while the data source role created moments ago is not yet usable by AppSync."""
    texts = " ".join(str(e.get("message", "")) for e in body.get("errors") or [])
    return "assume role" in texts or "not authorized to perform" in texts or "security token" in texts


def _first_write(ctx, url, key, query, variables):
    """The first request through a new role, repeated (at most 10 times) while the role settles."""
    end = _deadline(ctx, 120.0)
    pause = 2.0
    for _ in range(10):
        body = _post(ctx, url, key, query, variables)
        if not _role_settling(body) or time.monotonic() >= end:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _refusal(body):
    """(errorType, message head, origin without its request id) of a single-error answer."""
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {body!r}"
    message = str(errors[0].get("message", ""))
    head, _, tail = message.partition(" (")
    origin = tail.split(", Request ID: ")[0]
    return errors[0].get("errorType"), head, origin


def _stamp_of(ddb, table, ticket):
    item = ddb.get_item(TableName=table, Key={"ticket": {"S": ticket}}, ConsistentRead=True).get("Item")
    return None if item is None else item["stamp"]["S"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems resolver whose two PutItem actions target one item is refused whole:
    nothing is written and an existing item keeps its value, while two distinct keys both land.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-resolver-reference-dynamodb.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-tickets-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "ticket", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ticket", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-ticketrole-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-tickets", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="write-tickets"),
                             "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-ticketapi-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = _deadline(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        if time.monotonic() >= end:
            raise AssertionError(f"schema creation never finished; last status {state!r}")
        time.sleep(2)
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema creation ended {state!r}"

    appsync.create_data_source(
        apiId=api_id, name="tickets", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="stampPair",
                            dataSourceName="tickets", runtime=RUNTIME,
                            code=PAIR_CODE.replace("__TABLE__", table))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    base = "tk-" + table[-8:]
    one, two, fresh, partner = base + "-1", base + "-2", base + "-3", base + "-4"

    body = _first_write(ctx, url, api_key, STAMP, {"a": one, "b": two, "s": "issued"})
    assert body == {"data": {"stampPair": 2}}, f"a transaction on two distinct keys answered {body!r}"
    stamps = (_stamp_of(ddb, table, one), _stamp_of(ddb, table, two))
    assert stamps == ("issued", "issued"), f"both distinct keys must be written, the table holds {stamps!r}"

    body = _post(ctx, url, api_key, STAMP, {"a": one, "b": one, "s": "reissued"})
    assert body.get("data") == {"stampPair": None}, f"the refused transaction must null its field: {body!r}"
    got = _refusal(body)
    assert got == (REFUSED_TYPE, REFUSED_HEAD, REFUSED_ORIGIN), (
        f"two actions on one stored item: expected {(REFUSED_TYPE, REFUSED_HEAD, REFUSED_ORIGIN)!r}, "
        f"got {got!r}"
    )
    assert _stamp_of(ddb, table, one) == "issued", (
        f"the refused transaction changed the stored item to {_stamp_of(ddb, table, one)!r}"
    )

    body = _post(ctx, url, api_key, STAMP, {"a": fresh, "b": fresh, "s": "new"})
    got = _refusal(body)
    assert got == (REFUSED_TYPE, REFUSED_HEAD, REFUSED_ORIGIN), (
        f"two actions on one new item: expected {(REFUSED_TYPE, REFUSED_HEAD, REFUSED_ORIGIN)!r}, got {got!r}"
    )
    assert _stamp_of(ddb, table, fresh) is None, (
        f"the refused transaction wrote the new item with stamp {_stamp_of(ddb, table, fresh)!r}"
    )

    body = _post(ctx, url, api_key, STAMP, {"a": fresh, "b": partner, "s": "new"})
    assert body == {"data": {"stampPair": 2}}, f"the same key paired with a distinct one answered {body!r}"
    stamps = (_stamp_of(ddb, table, fresh), _stamp_of(ddb, table, partner))
    assert stamps == ("new", "new"), f"the legal pair must write both items, the table holds {stamps!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
