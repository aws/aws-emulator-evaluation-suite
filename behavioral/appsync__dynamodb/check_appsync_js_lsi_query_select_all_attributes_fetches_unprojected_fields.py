"""appsync-js-lsi-query-select-all-attributes-fetches-unprojected-fields."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-lsi-query-select-all-attributes-fetches-unprojected-fields"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_SDL = """
type Entry { owner: ID! slot: String rank: Int memo: String }
type Query { ranked(owner: ID!, select: String): [Entry] }
schema { query: Query }
"""

_RANKED_CODE = """
import { util } from '@aws-appsync/utils';
import { query } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  const input = { query: { owner: { eq: ctx.args.owner } }, index: 'byRank', consistentRead: true };
  if (ctx.args.select) { input.select = ctx.args.select; }
  return query(input);
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.items;
}
"""

_RANKED = ("query Ranked($o: ID!, $s: String) "
           "{ ranked(owner: $o, select: $s) { owner slot rank memo } }")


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
    """A resolver Query on a KEYS_ONLY local secondary index returns non-projected attributes only
    with select ALL_ATTRIBUTES, fetched from the table; by default it returns the projection.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-ranks-")
    role = ctx.unique_name("sim2real-xsvc-ranks-role-")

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
        KeySchema=[{"AttributeName": "owner", "KeyType": "HASH"},
                   {"AttributeName": "slot", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "owner", "AttributeType": "S"},
                              {"AttributeName": "slot", "AttributeType": "S"},
                              {"AttributeName": "rank", "AttributeType": "N"}],
        LocalSecondaryIndexes=[{
            "IndexName": "byRank",
            "KeySchema": [{"AttributeName": "owner", "KeyType": "HASH"},
                          {"AttributeName": "rank", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"}}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    iam.put_role_policy(RoleName=role, PolicyName="rank-index", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:Query"],
            "Resource": [table_arn, f"{table_arn}/index/byRank"]}]}))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-ranks-"), authenticationType="API_KEY",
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
        apiId=api_id, name="ranks", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="ranked",
                            dataSourceName="ranks", runtime=_RUNTIME, code=_RANKED_CODE)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["uris"]["GRAPHQL"]

    owner, other = "alpha", "beta"
    rows = [(owner, "s-one", 30), (owner, "s-two", 10), (owner, "s-three", 20), (other, "s-four", 5)]
    for who, slot, rank in rows:
        ddb.put_item(TableName=table, Item={
            "owner": {"S": who}, "slot": {"S": slot}, "rank": {"N": str(rank)},
            "memo": {"S": f"memo-{slot}"}})

    # The index orders by rank; only the queried partition comes back.
    in_rank_order = [(owner, "s-two", 10), (owner, "s-three", 20), (owner, "s-one", 30)]
    full = _first_read(ctx, url, api_key, _RANKED, {"o": owner, "s": "ALL_ATTRIBUTES"})
    want_full = [{"owner": o, "slot": s, "rank": r, "memo": f"memo-{s}"} for o, s, r in in_rank_order]
    assert full == {"data": {"ranked": want_full}}, (
        f"ALL_ATTRIBUTES on the KEYS_ONLY index should return every memo: {full!r}"
    )

    keys_only = [{"owner": o, "slot": s, "rank": r, "memo": None} for o, s, r in in_rank_order]
    projected = _post(ctx, url, api_key, _RANKED, {"o": owner, "s": "ALL_PROJECTED_ATTRIBUTES"})
    assert projected == {"data": {"ranked": keys_only}}, (
        f"ALL_PROJECTED_ATTRIBUTES should return only the projected keys: {projected!r}"
    )
    default = _post(ctx, url, api_key, _RANKED, {"o": owner, "s": None})
    assert default == {"data": {"ranked": keys_only}}, (
        f"without select the resolver should return only the projected keys: {default!r}"
    )

    # The memos live only on the table items: the index itself does not carry them.
    direct = ddb.query(
        TableName=table, IndexName="byRank", ConsistentRead=True,
        KeyConditionExpression="#o = :o", ExpressionAttributeNames={"#o": "owner"},
        ExpressionAttributeValues={":o": {"S": owner}}, Select="ALL_PROJECTED_ATTRIBUTES",
    )["Items"]
    assert all("memo" not in item for item in direct) and len(direct) == 3, (
        f"the KEYS_ONLY index should hold three items without memo: {direct!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
