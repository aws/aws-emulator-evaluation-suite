"""appsync-js-transact-condition-check-without-key-rejected-writes-nothing."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-condition-check-without-key-rejected-writes-nothing"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_SCHEMA = """
type Booking { ref: ID room: ID }
type Mutation {
  bookChecked(ref: ID!, room: ID!): [Booking]
  bookUnchecked(ref: ID!, room: ID!): [Booking]
}
type Query { none: Int }
schema { query: Query mutation: Mutation }
"""

_RESPONSE = """
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.keys;
}
"""


def _resolver(bookings: str, rooms: str, with_key: bool) -> str:
    """A transaction writing a booking only while its room exists; ``with_key`` alone differs."""
    check_key = "key: util.dynamodb.toMapValues({ room: ctx.args.room }), " if with_key else ""
    return f"""
import {{ util }} from '@aws-appsync/utils';
export function request(ctx) {{
  return {{
    operation: 'TransactWriteItems',
    transactItems: [
      {{ table: '{bookings}', operation: 'PutItem',
         key: util.dynamodb.toMapValues({{ ref: ctx.args.ref }}),
         attributeValues: util.dynamodb.toMapValues({{ room: ctx.args.room }}) }},
      {{ table: '{rooms}', operation: 'ConditionCheck', {check_key}
         condition: {{ expression: 'attribute_exists(room)' }} }},
    ],
  }};
}}
""" + _RESPONSE


_CHECKED = "mutation M($r: ID!, $m: ID!) { bookChecked(ref: $r, room: $m) { ref room } }"
_UNCHECKED = "mutation M($r: ID!, $m: ID!) { bookUnchecked(ref: $r, room: $m) { ref room } }"


def _gone(fn, *missing: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's not-found codes."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _new_table(ctx, ddb, name: str, hash_key: str) -> str:
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": hash_key, "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": hash_key, "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    return arn


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _graphql(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    """POST one GraphQL document to the API's published endpoint and decode the reply."""
    target, headers = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target, method="POST",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key, **headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            code, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        code, text = exc.code, exc.read().decode()
    assert code == 200, f"GraphQL POST answered HTTP {code}: {text[:400]!r}"
    return json.loads(text)


def _propagating(error: dict) -> bool:
    """An answer meaning the data source role or its policy is not yet usable."""
    return error.get("errorType") == "Unauthorized" or (
        "is not authorized to perform" in (error.get("message") or ""))


def _once_role_works(ctx, url, key, query, variables) -> dict:
    """Repeat a call while AppSync cannot yet assume the new data source role."""
    for attempt in range(8):
        body = _graphql(ctx, url, key, query, variables)
        errs = body.get("errors") or []
        if not errs or not _propagating(errs[0]):
            return body
        time.sleep(min(2 ** attempt, 8, max(1.0, (ctx.time_left() or 300.0) - 30)))
    raise AssertionError(f"the data source role was never assumable: {body!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A ConditionCheck item in a JS TransactWriteItems request must carry the item's key: without
    it the whole transaction is refused and its PutItem writes nothing to DynamoDB.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")
    bookings = ctx.unique_name("sim2real-xsvc-bookings-")
    rooms = ctx.unique_name("sim2real-xsvc-rooms-")
    role = ctx.unique_name("sim2real-xsvc-bookings-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))

    bookings_arn = _new_table(ctx, ddb, bookings, "ref")
    rooms_arn = _new_table(ctx, ddb, rooms, "room")
    iam.put_role_policy(RoleName=role, PolicyName="bookings-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": bookings_arn},
            {"Effect": "Allow", "Action": ["dynamodb:ConditionCheckItem"],
             "Resource": rooms_arn}]}))
    for name in (bookings, rooms):
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-bookings-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300.0) - 60))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"the schema did not build: {status!r}"

    # A transaction names its tables itself; the data source supplies the role and Region.
    appsync.create_data_source(apiId=api_id, name="bookings", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": bookings, "awsRegion": ctx.region})
    for field, with_key in (("bookChecked", True), ("bookUnchecked", False)):
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                dataSourceName="bookings", runtime=_JS,
                                code=_resolver(bookings, rooms, with_key))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["uris"]["GRAPHQL"]

    room = "room-7"
    ddb.put_item(TableName=rooms, Item={"room": {"S": room}})

    # Positive control: the legal neighbour, the same transaction whose ConditionCheck has a key.
    booked = _once_role_works(ctx, url, key, _CHECKED, {"r": "ref-ok", "m": room})
    assert booked == {"data": {"bookChecked": [
        {"ref": "ref-ok", "room": None}, {"ref": None, "room": room}]}}, (
        f"the keyed transaction should return each item's key in request order: {booked!r}"
    )
    written = ddb.get_item(TableName=bookings, Key={"ref": {"S": "ref-ok"}},
                           ConsistentRead=True).get("Item")
    assert written == {"ref": {"S": "ref-ok"}, "room": {"S": room}}, (
        f"the keyed transaction did not write its booking: {written!r}"
    )

    refused = _graphql(ctx, url, key, _UNCHECKED, {"r": "ref-bad", "m": room})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error: {refused!r}"
    assert refused.get("data") == {"bookUnchecked": None}, (
        f"a refused transaction must resolve to null: {refused!r}"
    )
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("Code", "TransactConditionCheck requires a key to be provided"), (
        f"the keyless ConditionCheck gave {got!r}"
    )

    # The refused transaction's PutItem must not have landed, and the room is untouched.
    absent = ddb.get_item(TableName=bookings, Key={"ref": {"S": "ref-bad"}}, ConsistentRead=True)
    assert "Item" not in absent, f"the refused transaction wrote its booking: {absent['Item']!r}"
    kept = ddb.get_item(TableName=rooms, Key={"room": {"S": room}}, ConsistentRead=True)["Item"]
    assert kept == {"room": {"S": room}}, f"the room item changed: {kept!r}"
    count = ddb.scan(TableName=bookings, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 1, f"the bookings table should hold only the control's booking, holds {count}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
