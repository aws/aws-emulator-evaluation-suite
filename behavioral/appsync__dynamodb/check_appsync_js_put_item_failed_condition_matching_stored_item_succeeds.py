"""appsync-js-put-item-failed-condition-matching-stored-item-succeeds."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-put-item-failed-condition-matching-stored-item-succeeds"
GROUP = "js-dynamodb-putitem"
SERVICES = ["appsync", "dynamodb"]

# A failed condition makes the function read the stored item to compare it with the write.
ACTIONS = ["dynamodb:PutItem", "dynamodb:GetItem"]

SDL = """
type Badge { id: ID! label: String stamp: Int }
type Query { noop: String }
type Mutation {
  claimBadge(id: ID!, label: String!, stamp: Int!): Badge
  claimBadgeIgnoringStamp(id: ID!, label: String!, stamp: Int!): Badge
}
schema { query: Query mutation: Mutation }
"""


def _handler(ignored: list[str]) -> str:
    """A create-only PutItem; ``ignored`` lists the attributes left out of the match on failure."""
    extra = f", equalsIgnore: {json.dumps(ignored)}" if ignored else ""
    return """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const { id, label, stamp } = ctx.args;
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id }),
    attributeValues: util.dynamodb.toMapValues({ label, stamp }),
    condition: { expression: 'attribute_not_exists(id)'""" + extra + """ },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""


def _claim(field: str) -> str:
    return (f"mutation($i: ID!, $l: String!, $s: Int!) "
            f"{{ {field}(id: $i, label: $l, stamp: $s) {{ id label stamp }} }}")


def _gone(fn, *codes: str):
    """Run a delete; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _deadline(ctx, cap_s: float) -> float:
    return time.monotonic() + max(15.0, min(cap_s, (ctx.time_left() or 300.0) - 60.0))


def _make_table(ctx, ddb) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-badge-")
    made = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_gone(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, made["TableDescription"]["TableArn"]


def _make_role(ctx, iam, table_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-badge-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ACTIONS, "Resource": [table_arn]}]}
    iam.put_role_policy(RoleName=name, PolicyName="table-access", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="table-access"), "NoSuchEntity"))
    return arn


def _make_api(ctx, appsync) -> tuple[str, str, str]:
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-badge-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    stop = _deadline(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < stop, f"schema creation never finished: {status!r}"
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    return api_id, api["uris"]["GRAPHQL"], key


def _tls(verify: Any) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, key: str, query: str, variables: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        ctx.endpoint_url(url), method="POST",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"content-type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def _settled(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    """Send until the API key and the data-source role are usable, at most 10 tries."""
    stop = _deadline(ctx, 120.0)
    pause = 1.0
    for _ in range(10):
        status, body = _post(ctx, url, key, query, variables)
        errors = body.get("errors") or []
        kinds = {e.get("errorType") or "" for e in errors}
        # A fresh role is refused ("Unable to assume role", or its first session token rejected)
        # until IAM has propagated it.
        stale_token = any((e.get("message") or "").startswith(
            "The security token included in the request is invalid") for e in errors)
        warming = (status == 401 or stale_token
                   or bool(kinds & {"Unauthorized", "DynamoDB:AccessDeniedException"}))
        if not warming or time.monotonic() > stop:
            assert status == 200, f"GraphQL answered HTTP {status}: {body!r}"
            return body
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"the API never became usable; last answer {status} {body!r}")


def _stored(ddb, table: str, badge_id: str) -> dict | None:
    return ddb.get_item(TableName=table, Key={"id": {"S": badge_id}}, ConsistentRead=True).get("Item")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """When a PutItem condition fails but the stored item equals the write (less equalsIgnore
    attributes), the mutation succeeds and returns the stored item; any other difference is refused.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(
        apiId=api_id, name="badges", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, ignored in (("claimBadge", []), ("claimBadgeIgnoringStamp", ["stamp"])):
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="badges",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_handler(ignored))

    first = _settled(ctx, url, key, _claim("claimBadge"), {"i": "gold", "l": "Gold", "s": 7})
    assert not first.get("errors"), f"the first create-only PutItem was refused: {first!r}"
    held = {"id": {"S": "gold"}, "label": {"S": "Gold"}, "stamp": {"N": "7"}}
    assert _stored(ddb, table, "gold") == held, (
        f"DynamoDB holds {_stored(ddb, table, 'gold')!r} after the first create")

    same = _settled(ctx, url, key, _claim("claimBadge"), {"i": "gold", "l": "Gold", "s": 7})
    assert not same.get("errors"), (
        f"repeating the identical create was refused although the stored item matches: {same!r}")
    assert same["data"]["claimBadge"] == {"id": "gold", "label": "Gold", "stamp": 7}, (
        f"the identical repeat returned {same['data']!r}")

    ignored = _settled(ctx, url, key, _claim("claimBadgeIgnoringStamp"),
                       {"i": "gold", "l": "Gold", "s": 99})
    assert not ignored.get("errors"), (
        f"a create differing only in an equalsIgnore attribute was refused: {ignored!r}")
    assert ignored["data"]["claimBadgeIgnoringStamp"] == {"id": "gold", "label": "Gold", "stamp": 7}, (
        f"expected the stored item (stamp 7) back, not the requested stamp 99; "
        f"got {ignored['data']!r}")

    refusals = (
        ("claimBadge", {"i": "gold", "l": "Gold", "s": 99}),
        ("claimBadgeIgnoringStamp", {"i": "gold", "l": "Silver", "s": 7}),
    )
    for field, variables in refusals:
        differs = _settled(ctx, url, key, _claim(field), variables)
        errors = differs.get("errors") or []
        assert len(errors) == 1, (
            f"expected one error from {field} when a compared attribute differs, got {differs!r}")
        # The message ends in a per-request id; everything before it is fixed.
        got = (errors[0].get("errorType"), (errors[0].get("message") or "").partition(" (Service:")[0])
        assert got == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
            f"{field} differing in a compared attribute answered {got!r}")
        assert (differs.get("data") or {}).get(field) is None, (
            f"the refused {field} still returned data: {differs!r}")
    assert _stored(ddb, table, "gold") == held, (
        f"none of the repeats may change the stored item; DynamoDB holds "
        f"{_stored(ddb, table, 'gold')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
