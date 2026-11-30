"""sync-on-unversioned-data-source-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sync-on-unversioned-data-source-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query }
type Row { id: ID! label: String }
type Query { syncVersioned: [Row] syncPlain: [Row] }
"""

# The same Sync handler is attached to a versioned and to an unversioned data source.
SYNC_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'Sync', limit: 50 };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.items;
}
"""

VERSIONED_DOC = "query V { syncVersioned { id label } }"
PLAIN_DOC = "query P { syncPlain { id label } }"


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    """A wait bound under the check's remaining time, never below a floor."""
    return max(20.0, min(cap, _time_left(ctx) - 60.0))


def _until(read, done, *, budget_s: float, what: str):
    """Re-read until ``done(value)``; raise quoting the last value once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _post(ctx, url, headers, document):
    """One GraphQL request with no variables; ``(HTTP status, JSON body)``."""
    reply = requests.post(url, json={"query": document}, headers=headers, timeout=30,
                          verify=ctx.http_verify)
    return reply.status_code, (reply.json() if reply.content else {})


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _make_table(ctx, ddb, prefix, attrs):
    """An on-demand table keyed by ``attrs`` (name, key type); its delete is registered."""
    name = ctx.unique_name(prefix)
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": a, "KeyType": k} for a, k in attrs],
        AttributeDefinitions=[{"AttributeName": a, "AttributeType": "S"} for a, _ in attrs],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name),
                             "ResourceNotFoundException"))
    return name, arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Sync request answers with the base table's items through a versioned DynamoDB data
    source, and the same Sync request through an unversioned one over that table is refused.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-sync.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")

    base, base_arn = _make_table(ctx, ddb, "sim2real-xsvc-syncb-", [("id", "HASH")])
    delta, delta_arn = _make_table(ctx, ddb, "sim2real-xsvc-syncd-",
                                   [("ds_pk", "HASH"), ("ds_sk", "RANGE")])
    for name in (base, delta):
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-sync-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="sync-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:Scan", "dynamodb:Query"],
            "Resource": [base_arn, delta_arn]}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-sync-"),
                                 authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _until(lambda: gql.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), budget_s=_budget(ctx, 120),
                    what="schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    gql.create_data_source(
        apiId=api_id, name="versioned", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region, "versioned": True,
                        "deltaSyncConfig": {"baseTableTTL": 60, "deltaSyncTableName": delta,
                                            "deltaSyncTableTTL": 30}})
    gql.create_data_source(apiId=api_id, name="plain", type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": base, "awsRegion": ctx.region})
    js = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    for field, source in (("syncVersioned", "versioned"), ("syncPlain", "plain")):
        gql.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                            dataSourceName=source, code=SYNC_CODE, runtime=js)
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    headers = {"x-api-key": key, **route}

    row = ctx.unique_name("row-")
    ddb.put_item(TableName=base, Item={"id": {"S": row}, "label": {"S": "stored"}})

    # The data source role takes a while to be usable: wait for three clean syncs in a row.
    streak: list = []

    def clean_sync():
        code, body = _post(ctx, url, headers, VERSIONED_DOC)
        ok = code == 200 and not body.get("errors") and \
            (body.get("data") or {}).get("syncVersioned") == [{"id": row, "label": "stored"}]
        streak.append(ok)
        return streak[-3:], body

    _until(clean_sync, lambda r: r[0] == [True, True, True], budget_s=_budget(ctx, 180),
           what="three clean syncs through the versioned data source")

    code, body = _post(ctx, url, headers, PLAIN_DOC)
    errors = body.get("errors") or []
    assert code == 200 and len(errors) == 1, f"syncPlain answered {code} {body!r}"
    assert body.get("data") == {"syncPlain": None}, (
        f"the refused sync still returned items {body.get('data')!r}")
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("Code", "Unsupported operation 'Sync'."), (
        f"a Sync through the unversioned data source was answered {got!r}")

    code, body = _post(ctx, url, headers, VERSIONED_DOC)
    assert code == 200 and not body.get("errors"), f"syncVersioned failed after: {code} {body!r}"
    assert body["data"]["syncVersioned"] == [{"id": row, "label": "stored"}], (
        f"syncVersioned after the refusal returned {body['data']['syncVersioned']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
