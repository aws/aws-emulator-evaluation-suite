"""appsync-js-add-helper-sets-value-rather-than-summing."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-add-helper-sets-value-rather-than-summing"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_SDL = """
type Badge { tier: String }
type Player { id: ID! score: Int badge: Badge }
type Query { player(id: ID!): Player }
type Mutation {
  award(id: ID!, score: Int!, tier: String!): Player
  raiseScore(id: ID!, by: Int!): Player
}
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

_AWARD_CODE = """
import { util } from '@aws-appsync/utils';
import { update, operations } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return update({
    key: { id: ctx.args.id },
    update: {
      score: operations.add(ctx.args.score),
      badge: operations.add({ tier: ctx.args.tier }),
    },
  });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_RAISE_CODE = """
import { util } from '@aws-appsync/utils';
import { update, operations } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return update({ key: { id: ctx.args.id }, update: { score: operations.increment(ctx.args.by) } });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_AWARD = ("mutation Award($id: ID!, $s: Int!, $t: String!) "
          "{ award(id: $id, score: $s, tier: $t) { id score badge { tier } } }")
_RAISE = "mutation Raise($id: ID!, $by: Int!) { raiseScore(id: $id, by: $by) { id score badge { tier } } }"
_PLAYER = "query Player($id: ID!) { player(id: $id) { id score badge { tier } } }"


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
    """The APPSYNC_JS add(value) helper writes the given value into the attribute, creating it when
    absent and replacing a stored number rather than summing, unlike increment(amount).

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-players-")
    role = ctx.unique_name("sim2real-xsvc-players-role-")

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
    iam.put_role_policy(RoleName=role, PolicyName="player-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:UpdateItem"],
            "Resource": table_arn}]}))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-players-"), authenticationType="API_KEY",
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
        apiId=api_id, name="players", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="player",
                            dataSourceName="players", runtime=_RUNTIME, code=_READ_CODE)
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="award",
                            dataSourceName="players", runtime=_RUNTIME, code=_AWARD_CODE)
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="raiseScore",
                            dataSourceName="players", runtime=_RUNTIME, code=_RAISE_CODE)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["uris"]["GRAPHQL"]

    veteran, rookie = "veteran", "rookie"
    ddb.put_item(TableName=table, Item={
        "id": {"S": veteran}, "score": {"N": "5"}, "badge": {"M": {"tier": {"S": "bronze"}}}})
    ddb.put_item(TableName=table, Item={"id": {"S": rookie}})

    seen = _first_read(ctx, url, api_key, _PLAYER, {"id": veteran})
    assert seen.get("data", {}).get("player") == {
        "id": veteran, "score": 5, "badge": {"tier": "bronze"}}, (
        f"the seeded player did not read back through the resolver: {seen!r}"
    )

    # On stored values add() replaces: 5 becomes 2, never 7, and the map is swapped whole.
    awarded = _post(ctx, url, api_key, _AWARD, {"id": veteran, "s": 2, "t": "silver"})
    assert awarded == {"data": {"award": {"id": veteran, "score": 2, "badge": {"tier": "silver"}}}}, (
        f"add(2) over score 5 should leave score 2: {awarded!r}"
    )
    stored = ddb.get_item(TableName=table, Key={"id": {"S": veteran}}, ConsistentRead=True)["Item"]
    assert stored == {"id": {"S": veteran}, "score": {"N": "2"},
                      "badge": {"M": {"tier": {"S": "silver"}}}}, (
        f"DynamoDB should hold score 2 and tier silver: {stored!r}"
    )

    # On an item without the attributes add() creates them.
    created = _post(ctx, url, api_key, _AWARD, {"id": rookie, "s": 2, "t": "silver"})
    assert created == {"data": {"award": {"id": rookie, "score": 2, "badge": {"tier": "silver"}}}}, (
        f"add() on an item without the attributes should create them: {created!r}"
    )
    fresh = ddb.get_item(TableName=table, Key={"id": {"S": rookie}}, ConsistentRead=True)["Item"]
    assert fresh == {"id": {"S": rookie}, "score": {"N": "2"},
                     "badge": {"M": {"tier": {"S": "silver"}}}}, (
        f"DynamoDB should hold the created attributes: {fresh!r}"
    )

    # Contrast: increment() on the same stored number sums.
    raised = _post(ctx, url, api_key, _RAISE, {"id": veteran, "by": 2})
    assert raised == {"data": {"raiseScore": {"id": veteran, "score": 4, "badge": {"tier": "silver"}}}}, (
        f"increment(2) over score 2 should give 4: {raised!r}"
    )
    summed = ddb.get_item(TableName=table, Key={"id": {"S": veteran}}, ConsistentRead=True)["Item"]
    assert summed["score"] == {"N": "4"}, f"DynamoDB should hold score 4: {summed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
