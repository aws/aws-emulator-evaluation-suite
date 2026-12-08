"""js-condition-placeholder-without-expression-values-rejected-item-kept."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-condition-placeholder-without-expression-values-rejected-item-kept"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

SDL = """
type Locker { pk: ID! holder: String rev: Int }
type Query { locker(pk: ID!): Locker }
type Mutation {
  reserve(pk: ID!, holder: String!): Locker
  advance(pk: ID!, rev: Int!, supplyValues: Boolean!): Locker
}
schema { query: Query mutation: Mutation }
"""

# The condition names no value placeholder, so it carries no expressionValues at all.
RESERVE_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk: ctx.args.pk }),
    attributeValues: util.dynamodb.toMapValues({ holder: ctx.args.holder, rev: 1 }),
    condition: { expression: 'attribute_not_exists(pk)' },
  };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

# The condition uses :next; supplyValues decides whether its substitution is sent.
ADVANCE_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const condition = { expression: 'rev < :next' };
  if (ctx.args.supplyValues) {
    condition.expressionValues = util.dynamodb.toMapValues({ ':next': ctx.args.rev });
  }
  return {
    operation: 'UpdateItem',
    key: util.dynamodb.toMapValues({ pk: ctx.args.pk }),
    update: {
      expression: 'SET rev = :to',
      expressionValues: util.dynamodb.toMapValues({ ':to': ctx.args.rev }),
    },
    condition,
  };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

RESERVE_Q = ("mutation R($pk: ID!, $holder: String!) "
             "{ reserve(pk: $pk, holder: $holder) { pk holder rev } }")
ADVANCE_Q = ("mutation A($pk: ID!, $rev: Int!, $sv: Boolean!) "
             "{ advance(pk: $pk, rev: $rev, supplyValues: $sv) { pk holder rev } }")

DDB_SUFFIX = " (Service: DynamoDb, Status Code: 400, Request ID: "


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _until(ctx, cap_s):
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _gql(ctx, url, api_key, query, variables):
    """One API-key GraphQL POST; the decoded body, or the HTTP status and text on an HTTP error."""
    data = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "content-type": "application/json", "x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return {"http_status": exc.code, "text": exc.read().decode(errors="replace")[:400]}


def _role_not_ready(body):
    words = " ".join(str(e.get("message", "")) for e in body.get("errors") or [])
    return ("assume role" in words or "not authorized to perform" in words
            or "security token" in words)


def _first_call(ctx, url, api_key, query, variables):
    """The first request through the fresh data source role, retried while that role propagates."""
    end = _until(ctx, 120.0)
    pause = 2.0
    body = {}
    for _ in range(10):
        body = _gql(ctx, url, api_key, query, variables)
        if not _role_not_ready(body) or time.monotonic() >= end:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _one_error(body):
    """(errorType, message) of the only GraphQL error; a body without exactly one raises."""
    errors = body.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, (
        f"expected exactly one GraphQL error, got {body!r}")
    return errors[0].get("errorType"), errors[0].get("message")


def _dynamodb_text(message):
    """The DynamoDB text of a forwarded refusal, ahead of its service and request-id suffix."""
    head, sep, tail = (message or "").partition(DDB_SUFFIX)
    request_id, closed, _ = tail.partition(")")
    assert sep and closed and request_id.isalnum(), (
        f"the refusal did not carry DynamoDB's service suffix: {message!r}")
    return head


def _stored(ddb, table, pk):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _schema(ctx, appsync, api_id):
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    end = _until(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        assert time.monotonic() < end, f"schema creation did not finish: {status!r}"
        time.sleep(2)
    assert status["status"] in ("SUCCESS", "ACTIVE"), f"schema creation ended as {status!r}"


def _stack(ctx, appsync, ddb, iam):
    """A table, a role scoped to it, and an API-key API whose two mutations write through it."""
    table = ctx.unique_name("sim2real-xsvc-locker-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-lockerds-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="locker-writes", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:UpdateItem"],
            "Resource": table_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="locker-writes"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-lockerapi-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    _schema(ctx, appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="lockers", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, code in (("reserve", RESERVE_CODE), ("advance", ADVANCE_CODE)):
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                dataSourceName="lockers", runtime=RUNTIME, code=code)
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])
    return table, url, api_key


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver condition needs expressionValues only when its expression uses a value
    placeholder: one that does and omits them is refused by DynamoDB and leaves the item as it was.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ExpressionAttributeValues.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")
    table, url, api_key = _stack(ctx, appsync, ddb, iam)
    pk = "lk-" + table[-8:]

    # A placeholder-free condition with no expressionValues is evaluated, not dropped.
    body = _first_call(ctx, url, api_key, RESERVE_Q, {"pk": pk, "holder": "ines"})
    assert body == {"data": {"reserve": {"pk": pk, "holder": "ines", "rev": 1}}}, (
        f"the first reservation answered {body!r}")
    first = {"pk": {"S": pk}, "holder": {"S": "ines"}, "rev": {"N": "1"}}
    assert _stored(ddb, table, pk) == first, f"the table holds {_stored(ddb, table, pk)!r}"

    body = _gql(ctx, url, api_key, RESERVE_Q, {"pk": pk, "holder": "otto"})
    err_type, message = _one_error(body)
    got = (err_type, _dynamodb_text(message))
    assert got == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"reserving a taken locker was refused as {got!r}")
    assert _stored(ddb, table, pk) == first, (
        f"the refused reservation changed the item to {_stored(ddb, table, pk)!r}")

    # The placeholder :next with no expressionValues: DynamoDB refuses the whole UpdateItem.
    body = _gql(ctx, url, api_key, ADVANCE_Q, {"pk": pk, "rev": 5, "sv": False})
    err_type, message = _one_error(body)
    assert body.get("data") == {"advance": None}, f"the refused update returned {body!r}"
    assert err_type == "DynamoDB:DynamoDbException", (
        f"the undefined placeholder was refused with errorType {err_type!r}")
    want = ("1 validation error detected: Invalid ConditionExpression: An expression attribute "
            "value used in expression is not defined; attribute value: :next")
    got = _dynamodb_text(message)
    assert got == want, f"the undefined placeholder was refused with {got!r}, expected {want!r}"
    assert _stored(ddb, table, pk) == first, (
        f"the refused update changed the item to {_stored(ddb, table, pk)!r}")

    # The legal neighbour: the same update with :next supplied applies.
    body = _gql(ctx, url, api_key, ADVANCE_Q, {"pk": pk, "rev": 5, "sv": True})
    assert body == {"data": {"advance": {"pk": pk, "holder": "ines", "rev": 5}}}, (
        f"the update with expressionValues answered {body!r}")
    after = {"pk": {"S": pk}, "holder": {"S": "ines"}, "rev": {"N": "5"}}
    assert _stored(ddb, table, pk) == after, (
        f"after the supplied update the table holds {_stored(ddb, table, pk)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
