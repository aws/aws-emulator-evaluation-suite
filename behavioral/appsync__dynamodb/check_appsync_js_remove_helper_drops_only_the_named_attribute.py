"""appsync-js-remove-helper-drops-only-the-named-attribute."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-remove-helper-drops-only-the-named-attribute"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_SDL = """
type Profile { id: ID! nickname: String city: String visits: Int }
type Query { profile(id: ID!): Profile }
type Mutation { forgetNickname(id: ID!): Profile }
schema { query: Query mutation: Mutation }
"""

_READ_CODE = """
import { util } from '@aws-appsync/utils';
import { get } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return get({ key: { id: ctx.args.id }, consistentRead: true });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_FORGET_CODE = """
import { util } from '@aws-appsync/utils';
import { update, operations } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return update({ key: { id: ctx.args.id }, update: { nickname: operations.remove() } });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_FORGET = "mutation Forget($id: ID!) { forgetNickname(id: $id) { id nickname city visits } }"
_PROFILE = "query Profile($id: ID!) { profile(id: $id) { id nickname city visits } }"


def _undo(fn, *gone_codes):
    """A teardown that raises unless ``fn`` succeeds or reports the resource already gone."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _post(ctx, url: str, api_key: str, document: str, variables: dict) -> dict:
    """One GraphQL POST to the API's published endpoint; returns the decoded body."""
    routed, extra = ctx.endpoint_route(url)
    request = urllib.request.Request(
        routed,
        method="POST",
        data=json.dumps({"query": document, "variables": variables}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": api_key, **extra},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read().decode()
    assert status == 200, f"GraphQL endpoint answered HTTP {status}: {text[:400]!r}"
    return json.loads(text)


def _first_read(ctx, url, api_key, document, variables) -> dict:
    """Retry a read while the data source role is not yet assumable (IAM propagation)."""
    for attempt in range(8):
        body = _post(ctx, url, api_key, document, variables)
        errors = body.get("errors") or []
        if not (errors and errors[0].get("errorType") == "Unauthorized"):
            return body
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the data source role never became assumable: {body!r}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The APPSYNC_JS remove() helper deletes just the named attribute from the keyed item, keeps
    its other attributes and other items intact, and removing it again is a successful no-op.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-profiles-")
    role = ctx.unique_name("sim2real-xsvc-profiles-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _remove_role(iam, role), "NoSuchEntity"))

    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    iam.put_role_policy(RoleName=role, PolicyName="profile-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:UpdateItem"],
            "Resource": table_arn}]}))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-profiles-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    for _ in range(25):
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED"):
            break
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema did not build: {state!r}"
    appsync.create_data_source(
        apiId=api_id, name="profiles", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="profile",
                            dataSourceName="profiles", runtime=_RUNTIME, code=_READ_CODE)
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="forgetNickname",
                            dataSourceName="profiles", runtime=_RUNTIME, code=_FORGET_CODE)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["uris"]["GRAPHQL"]

    target, bystander = "target", "bystander"
    for pid, nick in ((target, "zed"), (bystander, "quinn")):
        ddb.put_item(TableName=table, Item={
            "id": {"S": pid}, "nickname": {"S": nick}, "city": {"S": "Lisbon"},
            "visits": {"N": "2"}})

    seen = _first_read(ctx, url, api_key, _PROFILE, {"id": target})
    assert seen.get("data", {}).get("profile") == {
        "id": target, "nickname": "zed", "city": "Lisbon", "visits": 2}, (
        f"the seeded profile did not read back through the resolver: {seen!r}"
    )

    trimmed = {"id": target, "nickname": None, "city": "Lisbon", "visits": 2}
    first = _post(ctx, url, api_key, _FORGET, {"id": target})
    assert first == {"data": {"forgetNickname": trimmed}}, (
        f"remove() should return the item without nickname: {first!r}"
    )
    stored = ddb.get_item(TableName=table, Key={"id": {"S": target}}, ConsistentRead=True)["Item"]
    assert stored == {"id": {"S": target}, "city": {"S": "Lisbon"}, "visits": {"N": "2"}}, (
        f"DynamoDB should hold the item with only nickname gone: {stored!r}"
    )

    # REMOVE of an attribute the item no longer has succeeds and changes nothing.
    second = _post(ctx, url, api_key, _FORGET, {"id": target})
    assert second == {"data": {"forgetNickname": trimmed}}, (
        f"removing an already absent attribute should succeed unchanged: {second!r}"
    )
    again = ddb.get_item(TableName=table, Key={"id": {"S": target}}, ConsistentRead=True)["Item"]
    assert again == stored, f"the repeated remove changed the item: {again!r}"

    other = ddb.get_item(TableName=table, Key={"id": {"S": bystander}}, ConsistentRead=True)["Item"]
    assert other == {"id": {"S": bystander}, "nickname": {"S": "quinn"}, "city": {"S": "Lisbon"},
                     "visits": {"N": "2"}}, f"an item with another key was changed: {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
