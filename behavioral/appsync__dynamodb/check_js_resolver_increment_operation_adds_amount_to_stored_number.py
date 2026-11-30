"""js-resolver-increment-operation-adds-amount-to-stored-number."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-increment-operation-adds-amount-to-stored-number"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Counter { id: ID! hits: Int label: String }
type Query { counter(id: ID!): Counter }
type Mutation { bump(id: ID!, by: Int!): Counter }
schema { query: Query mutation: Mutation }
"""

READ_CODE = """
import { get } from '@aws-appsync/utils/dynamodb';
export function request(ctx) { return get({ key: { id: ctx.args.id }, consistentRead: true }); }
export function response(ctx) { return ctx.result; }
"""

BUMP_CODE = """
import { update, operations } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return update({ key: { id: ctx.args.id }, update: { hits: operations.increment(ctx.args.by) } });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

START = 41
STEP = 17


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _until(probe, ok, budget_s, what):
    """Read ``probe`` until ``ok`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last saw {value!r}")
        time.sleep(2)


def _gql(ctx, url, document, variables):
    """POST a SigV4-signed GraphQL document; ``(status, body)`` with HTTP errors as results."""
    creds = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    payload = json.dumps({"query": document, "variables": variables})
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    http = urllib.request.Request(url, data=payload.encode(), method="POST",
                                  headers=dict(req.headers.items()))
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(http, timeout=30, context=tls) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _resolve(ctx, url, document, variables):
    """``_gql`` retried, at most 10 times, while AppSync cannot yet assume the new data source role.

    A refused role assumption reaches no table, so the retry cannot apply an update twice.
    """
    delay = 1.0
    for _ in range(10):
        status, body = _gql(ctx, url, document, variables)
        errors = body.get("errors") or []
        if not any(e.get("errorType") == "Unauthorized"
                   and str(e.get("message", "")).startswith("Unable to assume role")
                   for e in errors):
            return status, body
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"AppSync could not assume the data source role after 10 tries: {body!r}")


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An APPSYNC_JS update with operations.increment(by) adds ``by`` to the stored DynamoDB number,
    returns the new value and leaves the item's other attributes as they were.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql_api = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-incr-")
    arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        Tags=tag_list,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-incr-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="table-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": arn,
                                                "Action": ["dynamodb:GetItem", "dynamodb:UpdateItem"]}]}))

    api = gql_api.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-incr-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: gql_api.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql_api.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _until(lambda: gql_api.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), 120, "schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    gql_api.create_data_source(apiId=api_id, name="counters", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    runtime = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    for type_name, field, code in (("Query", "counter", READ_CODE), ("Mutation", "bump", BUMP_CODE)):
        gql_api.create_resolver(apiId=api_id, typeName=type_name, fieldName=field, kind="UNIT",
                                dataSourceName="counters", runtime=runtime, code=code)

    item_id = ctx.unique_name("ctr-")
    label = f"label-{item_id}"
    ddb.put_item(TableName=table, Item={"id": {"S": item_id}, "hits": {"N": str(START)},
                                        "label": {"S": label}})

    url, _ = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    read_doc = "query R($id: ID!) { counter(id: $id) { id hits label } }"

    # While the new role propagates a read can also answer null with no error; the update is sent
    # only after three reads in a row return the seeded item.
    streak = []

    def _warm():
        reply = _resolve(ctx, url, read_doc, {"id": item_id})
        good = reply[0] == 200 and not reply[1].get("errors") and reply[1]["data"]["counter"]
        streak[:] = streak + [reply] if good else []
        return len(streak)

    _until(_warm, lambda n: n >= 3, 150, "three consecutive resolver reads of the seeded item")
    code, seen = streak[-1]
    assert code == 200 and not seen.get("errors"), f"the resolver read answered {code}: {seen!r}"
    assert seen["data"]["counter"]["hits"] == START, f"seeded counter read back as {seen!r}"

    bump_doc = "mutation B($id: ID!, $by: Int!) { bump(id: $id, by: $by) { id hits label } }"
    code, bumped = _resolve(ctx, url, bump_doc, {"id": item_id, "by": STEP})
    assert code == 200 and not bumped.get("errors"), f"increment mutation answered {code}: {bumped!r}"
    assert bumped["data"]["bump"]["hits"] == START + STEP, (
        f"the mutation returned hits {bumped['data']['bump']!r}, expected {START + STEP}")

    stored = ddb.get_item(TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True)["Item"]
    assert stored["hits"] == {"N": str(START + STEP)}, (
        f"DynamoDB holds hits {stored.get('hits')!r} after increment({STEP}) of {START}")
    assert stored["label"] == {"S": label}, f"increment touched another attribute: {stored!r}"
    assert set(stored) == {"id", "hits", "label"}, f"increment added attributes: {sorted(stored)!r}"

    code, again = _resolve(ctx, url, bump_doc, {"id": item_id, "by": STEP})
    assert code == 200 and not again.get("errors"), f"second increment answered {code}: {again!r}"
    stored = ddb.get_item(TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True)["Item"]
    assert stored["hits"] == {"N": str(START + 2 * STEP)}, (
        f"a second increment left hits {stored['hits']!r}, expected {START + 2 * STEP}")

    code, final = _resolve(ctx, url, read_doc, {"id": item_id})
    assert code == 200 and final["data"]["counter"]["hits"] == START + 2 * STEP, (
        f"the resolver read returned {final!r} after two increments")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
