"""vtl-update-item-false-condition-rejected-item-untouched."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-update-item-false-condition-rejected-item-untouched"
GROUP = "conditional-writes"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Row { pk: ID! label: String rev: Int }
type Query { row(pk: ID!): Row }
type Mutation { relabel(pk: ID!, label: String!, expectRev: Int!): Row }
schema { query: Query mutation: Mutation }
"""

# The write bumps `rev` and only applies while the stored `rev` equals the caller's expectation.
RELABEL_REQUEST = """{
  "version": "2018-05-29",
  "operation": "UpdateItem",
  "key": {"pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk)},
  "update": {
    "expression": "SET #lbl = :lbl ADD #rev :one",
    "expressionNames": {"#lbl": "label", "#rev": "rev"},
    "expressionValues": {
      ":lbl": $util.dynamodb.toDynamoDBJson($ctx.args.label),
      ":one": $util.dynamodb.toDynamoDBJson(1)
    }
  },
  "condition": {
    "expression": "#rev = :want",
    "expressionNames": {"#rev": "rev"},
    "expressionValues": {":want": $util.dynamodb.toDynamoDBJson($ctx.args.expectRev)}
  }
}"""

PASS_THROUGH = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type, $ctx.result)
#end
$util.toJson($ctx.result)"""

RELABEL = (
    "mutation M($pk: ID!, $label: String!, $want: Int!) "
    "{ relabel(pk: $pk, label: $label, expectRev: $want) { pk label rev } }"
)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, what, read, done, floor_s=20.0):
    """Poll ``read`` until ``done`` holds, inside the check's remaining time."""
    left = ctx.time_left()
    budget = max(floor_s, (left - 30.0) if left is not None else 120.0)
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last {value!r}")
        time.sleep(2.0)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url, api_key, query, variables):
    target, extra = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target,
        data=json.dumps({"query": query, "variables": variables}).encode(),
        method="POST",
        headers={"content-type": "application/json", "x-api-key": api_key, **extra},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _role_not_ready(reply):
    """AppSync answers this way while its freshly created service role is still propagating."""
    status, body = reply
    errs = body.get("errors") or []
    if status != 200 or len(errs) != 1:
        return False
    text = (errs[0].get("message") or "").lower()
    return "assume role" in text or "security token" in text or "not authorized" in text


def _graphql(ctx, url, api_key, query, variables):
    """One GraphQL request, re-sent (at most 10 times) only while the service role propagates."""
    for attempt in range(10):
        reply = _post(ctx, url, api_key, query, variables)
        left = ctx.time_left()
        if not _role_not_ready(reply) or (left is not None and left < 40):
            return reply
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    return reply


def _stored(ddb, table, pk):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An UpdateItem resolver whose condition is false is refused with ConditionalCheckFailed and
    leaves the stored item untouched; the same write with a true condition then applies.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-condition-expressions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-cond-")
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag_list,
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    table_arn = created["TableDescription"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-cond-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag_list)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="table-rw", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:UpdateItem"],
            "Resource": table_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="table-rw"),
                             "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-cond-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    url = api["uris"]["GRAPHQL"]
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    schema = _wait(ctx, "schema creation",
                   lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"))
    assert schema == "SUCCESS", f"the schema did not build: {schema!r}"

    _wait(ctx, "table ACTIVE", lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
          lambda s: s == "ACTIVE")
    appsync.create_data_source(apiId=api_id, name="rows", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="relabel",
                            dataSourceName="rows", requestMappingTemplate=RELABEL_REQUEST,
                            responseMappingTemplate=PASS_THROUGH)

    pk = ctx.unique_name("row-")
    ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "label": {"S": "first"},
                                        "rev": {"N": "3"}})
    seeded = _stored(ddb, table, pk)

    status, body = _graphql(ctx, url, api_key, RELABEL, {"pk": pk, "label": "stale", "want": 2})
    assert status == 200, f"a refused write still answers HTTP 200; got {status!r}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for the false condition: {body!r}"
    # The message ends with a per-request suffix naming the DynamoDB call and its request id.
    headline = (errors[0].get("message") or "").partition(" (Service: ")[0]
    got = (errors[0].get("errorType"), headline)
    assert got == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"a false condition must be refused as ConditionalCheckFailed; got {got!r}"
    )
    assert (body.get("data") or {}).get("relabel") is None, f"the refused field has data: {body!r}"
    after_refusal = _stored(ddb, table, pk)
    assert after_refusal == seeded, (
        f"the refused update changed the item: before {seeded!r}, after {after_refusal!r}"
    )

    status, body = _graphql(ctx, url, api_key, RELABEL, {"pk": pk, "label": "second", "want": 3})
    assert status == 200 and not body.get("errors"), (
        f"the update whose condition holds must apply; got {status!r}: {body!r}"
    )
    assert body["data"]["relabel"] == {"pk": pk, "label": "second", "rev": 4}, (
        f"the applied update returned the wrong item: {body['data']!r}"
    )
    final = _stored(ddb, table, pk)
    assert final == {"pk": {"S": pk}, "label": {"S": "second"}, "rev": {"N": "4"}}, (
        f"DynamoDB does not hold the applied update: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
