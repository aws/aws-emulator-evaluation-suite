"""appsync-js-to-number-set-stores-a-number-set-not-a-string-set."""

from __future__ import annotations

import json
import time
from decimal import Decimal

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-to-number-set-stores-a-number-set-not-a-string-set"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Tally { id: ID! scores: [Float] labels: [String] raw: [Float] }
type Query { unused(id: ID!): Tally }
type Mutation { tally(id: ID!, scores: [Float!]!, labels: [String!]!): Tally }
schema { query: Query mutation: Mutation }
"""

# The numbers written as a number set and untouched as a list, beside a string set of labels.
_CODE = """
import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  const scores = ctx.args.scores;
  return ddb.put({
    key: { id: ctx.args.id },
    item: {
      scores: ddb.toNumberSet(scores),
      labels: ddb.toStringSet(ctx.args.labels),
      raw: scores,
    },
  });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_MUTATION = (
    "mutation T($id: ID!, $s: [Float!]!, $l: [String!]!) "
    "{ tally(id: $id, scores: $s, labels: $l) { id scores labels raw } }"
)


def _guard(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait(read, done, what, budget_s=120.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when out of time."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _drop_api(appsync, api_id):
    appsync.delete_graphql_api(apiId=api_id)

    def gone():
        try:
            appsync.get_graphql_api(apiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _wait(gone, bool, f"deletion of GraphQL API {api_id}", budget_s=60.0)


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _table(ctx, ddb, kind, tag_list):
    name = ctx.unique_name(f"sim2real-xsvc-{kind}-")
    arn = ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag_list,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_guard(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn




def _propagating(error):
    """True for the answers a just-created data-source role gives before IAM has propagated it."""
    message = error.get("message", "")
    if error.get("errorType") == "Unauthorized":
        return message.startswith("Unable to assume role")
    return error.get("errorType") == "DynamoDB:DynamoDbException" and message.startswith(
        "The security token included in the request is invalid."
    )


def _ask(ctx, url, key, query, variables):
    """One GraphQL POST, repeated only while the new data-source role is still propagating."""
    last = None
    pause = 2.0
    for _ in range(10):
        try:
            resp = requests.post(
                url, json={"query": query, "variables": variables},
                headers={"x-api-key": key}, verify=ctx.http_verify, timeout=30,
            )
        except requests.ConnectionError as exc:
            last = {"connection": str(exc)[:200]}
        else:
            assert resp.status_code == 200, (
                f"GraphQL POST answered {resp.status_code}: {resp.text[:400]!r}"
            )
            last = resp.json()
            errors = last.get("errors") or []
            if not errors or not _propagating(errors[0]):
                return last
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError(f"AppSync never assumed the data-source role; last answer {last!r}")


def _answer(ctx, url, key, query, variables):
    """The data of a GraphQL request that must succeed."""
    body = _ask(ctx, url, key, query, variables)
    assert not body.get("errors"), f"the request {variables!r} was refused: {body!r}"
    return body

@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver's toNumberSet stores a list as a DynamoDB number set (NS), unlike
    toStringSet (SS) and an untouched list (L), and the resolver returns its members as numbers.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/dynamodb-helpers-in-util-dynamodb-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table, table_arn = _table(ctx, ddb, "tallies", tag_list)

    role = ctx.unique_name("sim2real-xsvc-tallies-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tag_list,
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="write-tallies",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-tallies-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_guard(lambda: _drop_api(appsync, api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    schema = _wait(
        lambda: appsync.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] in ("SUCCESS", "FAILED"),
        "schema creation",
    )
    assert schema["status"] == "SUCCESS", f"schema creation ended {schema!r}"
    appsync.create_data_source(
        apiId=api_id, name="tallies", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="tally", dataSourceName="tallies",
        kind="UNIT", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE,
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    tally_id = ctx.unique_name("tally-")
    scores = [23, 1, 4.56]
    answer = _answer(ctx, url, key, _MUTATION, {"id": tally_id, "s": scores, "l": ["gold", "blue"]})

    item = ddb.get_item(TableName=table, Key={"id": {"S": tally_id}}, ConsistentRead=True)["Item"]
    assert list(item["scores"]) == ["NS"], f"toNumberSet stored {item['scores']!r}, not a number set"
    assert {Decimal(v) for v in item["scores"]["NS"]} == {Decimal("1"), Decimal("23"), Decimal("4.56")}, (
        f"the number set holds {item['scores']['NS']!r}; expected the members 1, 23 and 4.56"
    )
    assert list(item["labels"]) == ["SS"] and sorted(item["labels"]["SS"]) == ["blue", "gold"], (
        f"toStringSet stored {item['labels']!r}; expected the string set blue, gold"
    )
    raw = item["raw"].get("L")
    assert raw is not None and [list(v) for v in raw] == [["N"], ["N"], ["N"]], (
        f"the untouched list stored {item['raw']!r}; expected a list (L) of three numbers"
    )
    assert [Decimal(v["N"]) for v in raw] == [Decimal("23"), Decimal("1"), Decimal("4.56")], (
        f"the list stored {raw!r}; expected 23, 1, 4.56 in argument order"
    )

    returned = answer["data"]["tally"]
    assert returned["id"] == tally_id, f"the mutation returned id {returned['id']!r}"
    assert sorted(returned["scores"]) == [1, 4.56, 23], (
        f"the number set came back through the resolver as {returned['scores']!r}"
    )
    assert sorted(returned["labels"]) == ["blue", "gold"], (
        f"the string set came back through the resolver as {returned['labels']!r}"
    )
    assert returned["raw"] == [23, 1, 4.56], f"the list came back as {returned['raw']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
