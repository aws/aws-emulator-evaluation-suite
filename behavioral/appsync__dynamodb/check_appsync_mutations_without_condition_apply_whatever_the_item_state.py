"""appsync-mutations-without-condition-apply-whatever-the-item-state."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-mutations-without-condition-apply-whatever-the-item-state"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Seat { code: ID! holder: String fare: Int }
type Query { seat(code: ID!): Seat }
type Mutation {
  assign(code: ID!, holder: String!): Seat
  assignIfPresent(code: ID!, holder: String!): Seat
  replace(code: ID!, fare: Int!): Seat
  replaceIfAbsent(code: ID!, fare: Int!): Seat
  release(code: ID!): Seat
  releaseIfPresent(code: ID!): Seat
}
schema { query: Query mutation: Mutation }
"""

_RESPOND = """
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""


def _update(condition: str) -> str:
    return """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const req = {
    operation: 'UpdateItem',
    key: util.dynamodb.toMapValues({ code: ctx.args.code }),
    update: {
      expression: 'SET holder = :h',
      expressionValues: util.dynamodb.toMapValues({ ':h': ctx.args.holder }),
    },
  };
  %s
  return req;
}
""" % condition + _RESPOND


def _put(condition: str) -> str:
    return """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const req = {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ code: ctx.args.code }),
    attributeValues: util.dynamodb.toMapValues({ fare: ctx.args.fare }),
  };
  %s
  return req;
}
""" % condition + _RESPOND


def _delete(condition: str) -> str:
    return """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const req = { operation: 'DeleteItem', key: util.dynamodb.toMapValues({ code: ctx.args.code }) };
  %s
  return req;
}
""" % condition + _RESPOND

RESOLVERS = {
    "assign": _update(""),
    "assignIfPresent": _update("req.condition = { expression: 'attribute_exists(code)' };"),
    "replace": _put(""),
    "replaceIfAbsent": _put("req.condition = { expression: 'attribute_not_exists(code)' };"),
    "release": _delete(""),
    "releaseIfPresent": _delete("req.condition = { expression: 'attribute_exists(code)' };"),
}

COND_TYPE = "DynamoDB:ConditionalCheckFailedException"
COND_MSG = "The conditional request failed"


# DynamoDB answers these while a new data source role or its policy is still propagating.
_PROPAGATING = ("is not authorized to perform", "The security token included in the request is invalid")

def _gone_ok(undo, *codes):
    """Cleanup that treats only the listed not-found codes as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _post(ctx, url, key, query, variables):
    """One GraphQL POST with the API key; returns ``(http status, parsed body)``."""
    data = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _send(ctx, url, key, field, args, budget_s):
    """Call mutation ``field`` until neither the API key nor the data source role is still propagating."""
    params = ", ".join(f"${k}: {'Int' if k == 'fare' else ('ID' if k == 'code' else 'String')}!"
                       for k in args)
    passed = ", ".join(f"{k}: ${k}" for k in args)
    query = f"mutation M({params}) {{ {field}({passed}) {{ code holder fare }} }}"
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(10):
        status, body = _post(ctx, url, key, query, args)
        errors = body.get("errors") or []
        kinds = {e.get("errorType") for e in errors}
        unpropagated = any(any(s in str(e.get("message")) for s in _PROPAGATING) for e in errors)
        if (status != 401 and not unpropagated
                and "Unauthorized" not in kinds and "UnauthorizedException" not in kinds):
            return status, body
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"{field}: key or data source role never became usable: {status} {body!r}")


def _ok(answer, field):
    status, body = answer
    assert status == 200 and not body.get("errors"), f"{field} answered {status}: {body!r}"
    return body["data"][field]


def _refused(answer, field):
    """The (errorType, message) of a single condition refusal, its request id suffix removed."""
    status, body = answer
    errors = body.get("errors") or []
    assert status == 200 and len(errors) == 1, f"{field} was expected to be refused: {status} {body!r}"
    assert (body.get("data") or {}).get(field) is None, f"refused {field} still returned data: {body!r}"
    message = str(errors[0].get("message"))
    return errors[0].get("errorType"), message.partition(" (Service: ")[0]


def _item(ddb, table, code):
    return ddb.get_item(TableName=table, Key={"code": {"S": code}}, ConsistentRead=True).get("Item")


def _drop_table(ddb, table):
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With no condition section, UpdateItem upserts an absent item, PutItem overwrites a stored one
    and DeleteItem of an absent key succeeds; the same writes with a condition are refused.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-updateitem.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-nocond-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-nocond-")
    role_arn = iam.create_role(
        RoleName=role, Tags=marker,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="seats", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:UpdateItem", "dynamodb:PutItem", "dynamodb:DeleteItem"],
            "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-nocond-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = gql.create_api_key(apiId=api_id, expires=int(time.time()) + 3 * 86400)["apiKey"]["id"]

    gql.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = gql.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert state == "SUCCESS", f"schema creation ended in {state!r}"

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    gql.create_data_source(apiId=api_id, name="seats", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    js = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    for field, code in RESOLVERS.items():
        gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field, kind="UNIT",
                            dataSourceName="seats", runtime=js, code=code)
    url, _ = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    budget = max(30.0, min(180.0, (ctx.time_left() or 300.0) - 150.0))

    fresh = ctx.unique_name("seat-")
    guarded = ctx.unique_name("seat-")
    stored = ctx.unique_name("seat-")
    ddb.put_item(TableName=table, Item={"code": {"S": stored}, "holder": {"S": "kept"}, "fare": {"N": "10"}})

    # A condition requiring the item is evaluated: on an absent key it refuses and creates nothing.
    got = _refused(_send(ctx, url, key, "assignIfPresent", {"code": guarded, "holder": "x"}, budget),
                   "assignIfPresent")
    assert got == (COND_TYPE, COND_MSG), f"conditional update on an absent key gave {got!r}"
    assert _item(ddb, table, guarded) is None, f"refused update created {_item(ddb, table, guarded)!r}"

    # Without a condition the same update on an absent key creates the item.
    seat = _ok(_send(ctx, url, key, "assign", {"code": fresh, "holder": "ana"}, budget), "assign")
    assert seat == {"code": fresh, "holder": "ana", "fare": None}, f"unconditional update returned {seat!r}"
    assert _item(ddb, table, fresh) == {"code": {"S": fresh}, "holder": {"S": "ana"}}, (
        f"unconditional update stored {_item(ddb, table, fresh)!r}")

    # A put conditioned on absence refuses a stored item; without the condition it replaces it whole.
    got = _refused(_send(ctx, url, key, "replaceIfAbsent", {"code": stored, "fare": 99}, budget),
                   "replaceIfAbsent")
    assert got == (COND_TYPE, COND_MSG), f"conditional put on a stored key gave {got!r}"
    kept = {"code": {"S": stored}, "holder": {"S": "kept"}, "fare": {"N": "10"}}
    assert _item(ddb, table, stored) == kept, f"refused put changed the item: {_item(ddb, table, stored)!r}"
    seat = _ok(_send(ctx, url, key, "replace", {"code": stored, "fare": 99}, budget), "replace")
    assert seat == {"code": stored, "holder": None, "fare": 99}, f"unconditional put returned {seat!r}"
    assert _item(ddb, table, stored) == {"code": {"S": stored}, "fare": {"N": "99"}}, (
        f"unconditional put stored {_item(ddb, table, stored)!r}")

    # Without a condition a delete succeeds on a stored item and again once it is gone.
    seat = _ok(_send(ctx, url, key, "release", {"code": fresh}, budget), "release")
    assert seat == {"code": fresh, "holder": "ana", "fare": None}, f"delete returned {seat!r}"
    assert _item(ddb, table, fresh) is None, f"deleted item still stored: {_item(ddb, table, fresh)!r}"
    seat = _ok(_send(ctx, url, key, "release", {"code": fresh}, budget), "release")
    assert seat is None, f"deleting an absent key returned {seat!r}, expected null"
    assert _item(ddb, table, stored) == {"code": {"S": stored}, "fare": {"N": "99"}}, (
        f"deleting one key touched another: {_item(ddb, table, stored)!r}")

    # A delete conditioned on presence refuses the absent key and deletes the stored item.
    got = _refused(_send(ctx, url, key, "releaseIfPresent", {"code": fresh}, budget), "releaseIfPresent")
    assert got == (COND_TYPE, COND_MSG), f"conditional delete on an absent key gave {got!r}"
    assert _item(ddb, table, fresh) is None, f"refused delete left {_item(ddb, table, fresh)!r}"
    seat = _ok(_send(ctx, url, key, "releaseIfPresent", {"code": stored}, budget), "releaseIfPresent")
    assert seat == {"code": stored, "holder": None, "fare": 99}, f"conditional delete returned {seat!r}"
    assert _item(ddb, table, stored) is None, f"conditionally deleted item still stored: {_item(ddb, table, stored)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
