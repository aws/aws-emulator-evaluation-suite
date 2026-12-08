"""appsync-js-condition-placeholder-without-expression-values-rejected-item-kept."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-condition-placeholder-without-expression-values-rejected-item-kept"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Seat { seat: String! holder: String phase: String }
type Mutation {
  bookIfPhase(seat: String!, holder: String!, phase: String!): Seat
  bookIfPhaseUnbound(seat: String!, holder: String!): Seat
  bookIfPhaseSet(seat: String!, holder: String!): Seat
}
type Query { unused: String }
schema { query: Query mutation: Mutation }
"""

_RESPONSE = """
export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

# Compares the stored phase with a placeholder whose value the request supplies.
BOUND = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const { seat, holder, phase } = ctx.args;
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ seat }),
    attributeValues: util.dynamodb.toMapValues({ holder, phase: 'booked' }),
    condition: {
      expression: '#p = :wanted',
      expressionNames: { '#p': 'phase' },
      expressionValues: util.dynamodb.toMapValues({ ':wanted': phase }),
    },
  };
}
""" + _RESPONSE

# The same placeholder, with no expressionValues to resolve it.
UNBOUND = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const { seat, holder } = ctx.args;
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ seat }),
    attributeValues: util.dynamodb.toMapValues({ holder, phase: 'booked' }),
    condition: {
      expression: '#p = :wanted',
      expressionNames: { '#p': 'phase' },
    },
  };
}
""" + _RESPONSE

# A condition with no value placeholder needs no expressionValues.
VALUELESS = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const { seat, holder } = ctx.args;
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ seat }),
    attributeValues: util.dynamodb.toMapValues({ holder, phase: 'rebooked' }),
    condition: {
      expression: 'attribute_exists(#p)',
      expressionNames: { '#p': 'phase' },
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


def _stored(ddb, table: str, seat: str) -> dict:
    item = ddb.get_item(TableName=table, Key={"seat": {"S": seat}}, ConsistentRead=True)["Item"]
    return {k: v["S"] for k, v in item.items()}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS PutItem condition naming a value placeholder without expressionValues is refused and
    the item is untouched; the bound placeholder, and a condition with none, both write.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-seats-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "seat", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "seat", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-seatrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="conditional-put",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
            "Resource": table_arn}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="conditional-put"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-seatapi-"), authenticationType="API_KEY",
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
        apiId=api_id, name="seats", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, code in (("bookIfPhase", BOUND), ("bookIfPhaseUnbound", UNBOUND),
                        ("bookIfPhaseSet", VALUELESS)):
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                dataSourceName="seats", runtime=RUNTIME, code=code)

    seed = {"seat": "a1", "holder": "nobody", "phase": "open"}
    ddb.put_item(TableName=table, Item={k: {"S": v} for k, v in seed.items()})
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The first request through the new role repeats, a bounded number of times, while it settles.
    pause = 1.0
    for _ in range(10):
        unbound = _graphql(ctx, url, api_key,
                           'mutation { bookIfPhaseUnbound(seat: "a1", holder: "rin") '
                           '{ seat holder phase } }')
        if not _role_not_ready(unbound) or ctx.time_left() < 60:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    errors = unbound.get("errors") or []
    assert len(errors) == 1, f"the unbound placeholder must carry one error: {unbound!r}"
    got = (errors[0].get("errorType"), *_dynamodb_reason(errors[0].get("message") or ""))
    want = ("DynamoDB:DynamoDbException",
            "1 validation error detected: Invalid ConditionExpression: An expression "
            "attribute value used in expression "
            "is not defined; attribute value: :wanted",
            "Service: DynamoDb, Status Code: 400")
    assert got == want, f"the unbound placeholder was refused as {got!r}, expected {want!r}"
    assert (unbound.get("data") or {}).get("bookIfPhaseUnbound") is None, (
        f"the refused write still returned a seat: {unbound!r}")
    kept = _stored(ddb, table, "a1")
    assert kept == seed, f"the refused write changed the item to {kept!r}, expected {seed!r}"

    bound = _graphql(ctx, url, api_key,
                     'mutation { bookIfPhase(seat: "a1", holder: "rin", phase: "open") '
                     '{ seat holder phase } }')
    booked = {"seat": "a1", "holder": "rin", "phase": "booked"}
    assert bound == {"data": {"bookIfPhase": booked}}, (
        f"the bound placeholder answered {bound!r}, expected {booked!r}")
    assert _stored(ddb, table, "a1") == booked, (
        f"after the bound write the item is {_stored(ddb, table, 'a1')!r}, expected {booked!r}")

    valueless = _graphql(ctx, url, api_key,
                         'mutation { bookIfPhaseSet(seat: "a1", holder: "tal") '
                         '{ seat holder phase } }')
    rebooked = {"seat": "a1", "holder": "tal", "phase": "rebooked"}
    assert valueless == {"data": {"bookIfPhaseSet": rebooked}}, (
        f"the placeholder-free condition answered {valueless!r}, expected {rebooked!r}")
    assert _stored(ddb, table, "a1") == rebooked, (
        f"after the placeholder-free write the item is {_stored(ddb, table, 'a1')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
