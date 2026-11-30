"""transact-write-resolver-over-100-items-rejected-writes-nothing."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-resolver-over-100-items-rejected-writes-nothing"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { noop: String }
type Mutation { stockAll(bins: [String!]!): AWSJSON }
schema { query: Query mutation: Mutation }
"""

# One PutItem transaction entry per requested bin, all on one table.
_RESOLVER = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const transactItems = ctx.args.bins.map((bin) => ({
    table: ctx.env.BINS,
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ bin }),
    attributeValues: util.dynamodb.toMapValues({ level: 1 }),
  }));
  return { operation: 'TransactWriteItems', transactItems };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys;
}
"""

_OPERATION = "mutation S($b: [String!]!) { stockAll(bins: $b) }"


def _unless_gone(undo, *gone):
    """A cleanup calling ``undo``; the listed not-found codes alone mean nothing is left."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _allow(ctx, cap):
    """``cap`` seconds of waiting, trimmed to the runner's remaining time, at least 5 s."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _poll(ctx, read, accept, what, cap=120.0):
    """Read until ``accept`` holds; past the allowance raise with ``what`` and the last value."""
    stop = time.monotonic() + _allow(ctx, cap)
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(2)


def _delete_table(ctx, ddb, name):
    ddb.delete_table(TableName=name)
    stop = time.monotonic() + _allow(ctx, 90.0)
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {name} was still described after its delete")
        time.sleep(2)


def _delete_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _role_settling(errors):
    """True while AppSync cannot yet act through the data source's new role."""
    if not errors:
        return False
    kind, text = errors[0].get("errorType", ""), errors[0].get("message", "")
    return (kind == "Unauthorized" and "assume role" in text) or "security token" in text


def _stock(ctx, url, api_key, bins):
    """POST the mutation for ``bins``, repeated only while the data source role propagates."""
    pause, body = 1.0, None
    for _ in range(10):
        reply = requests.post(
            url, json={"query": _OPERATION, "variables": {"b": bins}},
            headers={"x-api-key": api_key}, verify=ctx.http_verify, timeout=30,
        )
        assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]!r}"
        body = reply.json()
        if not _role_settling(body.get("errors")):
            return body
        left = ctx.time_left()
        if left is not None and left < 30:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"the data source role never became usable; last answer {body!r}")


def _sole_error(body):
    """``(errorType, message)`` of the single GraphQL error, request details trimmed; success raises."""
    errors = body.get("errors")
    if not errors:
        raise AssertionError(f"expected the mutation to be refused, but it answered {body!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0]


def _stored_bins(ddb, table, prefix):
    """Every stored bin id starting with ``prefix``, read with consistent scans."""
    found, start = set(), {}
    while True:
        page = ddb.scan(TableName=table, ConsistentRead=True, **start)
        found.update(i["bin"]["S"] for i in page["Items"] if i["bin"]["S"].startswith(prefix))
        if "LastEvaluatedKey" not in page:
            return found
        start = {"ExclusiveStartKey": page["LastEvaluatedKey"]}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems resolver writes all 100 entries of a 100-item transaction, and one of 101
    entries is refused under DynamoDB's 100-item limit with not one of its items stored.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-bins-")
    table_arn = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "bin", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "bin", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=marker,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_unless_gone(lambda: _delete_table(ctx, ddb, table), "ResourceNotFoundException"))
    _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
          lambda s: s == "ACTIVE", f"table {table}")

    role = ctx.unique_name("sim2real-xsvc-bins-writer-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "appsync.amazonaws.com"}}],
        }),
        Tags=marker,
    )["Role"]["Arn"]
    ctx.on_cleanup(_unless_gone(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="stock-bins",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-bins-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    status = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"
    appsync.put_graphql_api_environment_variables(apiId=api_id, environmentVariables={"BINS": table})
    appsync.create_data_source(
        apiId=api_id, name="bins", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="stockAll", dataSourceName="bins",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_RESOLVER,
    )
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    first, second = ctx.unique_name("a-"), ctx.unique_name("b-")
    hundred = [f"{first}-{i}" for i in range(100)]

    accepted = _stock(ctx, url, api_key, hundred)
    assert not accepted.get("errors"), f"a 100-entry transaction was refused: {accepted!r}"
    keys = json.loads(accepted["data"]["stockAll"])
    assert keys == [{"bin": b} for b in hundred], (
        f"the 100-entry transaction answered {len(keys)} keys, expected all 100 in request order"
    )
    assert _stored_bins(ddb, table, first) == set(hundred), "the 100-entry transaction stored a partial set"

    oversized = [f"{second}-{i}" for i in range(101)]
    refused = _stock(ctx, url, api_key, oversized)
    assert refused.get("data", {}).get("stockAll") is None, f"a 101-entry transaction returned data: {refused!r}"
    assert _sole_error(refused) == (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: Value at 'TransactItems' failed to satisfy constraint: "
        "Member must have length less than or equal to 100",
    ), f"a 101-entry transaction answered {refused!r}"
    leaked = _stored_bins(ddb, table, second)
    assert leaked == set(), f"the refused transaction stored {len(leaked)} of its items: {sorted(leaked)[:5]!r}"

    retried = _stock(ctx, url, api_key, oversized[:100])
    assert not retried.get("errors"), f"the same bins cut to 100 entries were refused: {retried!r}"
    assert _stored_bins(ddb, table, second) == set(oversized[:100]), (
        "the 100-entry retry did not store exactly its 100 items"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
