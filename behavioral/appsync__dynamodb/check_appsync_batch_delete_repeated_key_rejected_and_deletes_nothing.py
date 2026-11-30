"""appsync-batch-delete-repeated-key-rejected-and-deletes-nothing."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-batch-delete-repeated-key-rejected-and-deletes-nothing"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """type Query { noop: String }
type Mutation { purge(ids: [ID!]!): AWSJSON }
schema { query: Query mutation: Mutation }
"""

# The request object is written out in full; TABLE_NAME is swapped for the check's table.
CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'BatchDeleteItem',
    tables: { 'TABLE_NAME': ctx.args.ids.map((id) => util.dynamodb.toMapValues({ pk: id })) },
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data['TABLE_NAME'];
}
"""

GQL = "mutation P($ids: [ID!]!) { purge(ids: $ids) }"

# Answers that mean the data source role has not reached AppSync yet, not a verdict.
_PROPAGATING = ("Unable to assume role", "The security token included in the request is invalid",
                "is not authorized to perform")


def _gone_ok(undo, *codes):
    """A teardown that tolerates only the resource's own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _until(ctx, read, done, what):
    """Re-read every 2 s until ``done(value)``, within the check's remaining time."""
    limit = time.monotonic() + max(20.0, min(180.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{what} never happened; last read {value!r}")
        time.sleep(2.0)


def _post(ctx, url, key, ids):
    resp = requests.post(url, json={"query": GQL, "variables": {"ids": ids}},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.json()


def _call(ctx, url, key, ids):
    """Send the mutation, repeating it (at most 10 times) only while the role still propagates."""
    for attempt in range(10):
        status, body = _post(ctx, url, key, ids)
        texts = [e.get("message") or "" for e in body.get("errors") or []]
        if not any(p in t for t in texts for p in _PROPAGATING):
            return status, body
        if (ctx.time_left() or 300.0) < 30:
            break
        time.sleep(min(2.0 * 2 ** attempt, 10.0))
    raise AssertionError(f"the data source role never took effect: {body!r}")


def _held(ddb, table, pk):
    item = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
    return item is not None


def _fixed_parts(message):
    """The message up to its service suffix, plus that suffix without the per-call request id."""
    head, _, tail = message.partition(" (Service: ")
    return head, tail.partition(", Request ID: ")[0]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A BatchDeleteItem resolver naming one key twice inherits BatchWriteItem's duplicate-key
    refusal: the whole batch fails and deletes nothing, while the same keys named once delete.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-delete-item.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-dupdel-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    for pk in ("first", "second", "third"):
        ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "kept": {"S": "yes"}})

    role = ctx.unique_name("sim2real-xsvc-dupdel-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=marker)["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-own-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:BatchWriteItem", "Resource": table_arn}],
    }))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-dupdel-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    status = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED", "NOT_APPLICABLE"), "schema creation")
    assert status == "SUCCESS", f"the schema ended {status!r}, expected 'SUCCESS'"

    appsync.create_data_source(apiId=api_id, name="keyed_rows", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="purge",
                            dataSourceName="keyed_rows", code=CODE.replace("TABLE_NAME", table),
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Positive control: one key, named once, is deleted and echoed back.
    status, body = _call(ctx, url, key, ["first"])
    assert status == 200 and not body.get("errors"), f"deleting one key failed: {status} {body!r}"
    echoed = json.loads(body["data"]["purge"])
    assert echoed == [{"pk": "first"}], f"the one-key batch echoed {echoed!r}, expected its key"
    assert not _held(ddb, table, "first"), "the one-key batch left its item in the table"

    # The refused batch names 'second' twice beside 'third'.
    status, body = _call(ctx, url, key, ["second", "third", "second"])
    assert status == 200, f"the repeated-key batch answered HTTP {status}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the repeated-key batch must carry one error, got {body!r}"
    got = (errors[0].get("errorType"), *_fixed_parts(errors[0].get("message") or ""))
    want = ("DynamoDB:DynamoDbException", "Provided list of item keys contains duplicates",
            "DynamoDb, Status Code: 400")
    assert got == want, f"the repeated-key refusal was {got!r}, expected {want!r}"
    assert (body.get("data") or {}).get("purge") is None, (
        f"the refused batch still answered data {body.get('data')!r}")
    assert _held(ddb, table, "second") and _held(ddb, table, "third"), (
        "the refused batch deleted an item; a refused BatchWriteItem writes nothing")

    # The same keys named once each are deleted.
    status, body = _call(ctx, url, key, ["second", "third"])
    assert status == 200 and not body.get("errors"), f"the deduplicated batch failed: {status} {body!r}"
    echoed = json.loads(body["data"]["purge"])
    assert echoed == [{"pk": "second"}, {"pk": "third"}], (
        f"the deduplicated batch echoed {echoed!r}, expected both keys in request order")
    left = [pk for pk in ("first", "second", "third") if _held(ddb, table, pk)]
    assert left == [], f"after the deduplicated batch the table still holds {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
