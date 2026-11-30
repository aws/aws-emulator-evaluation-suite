"""vtl-transact-write-item-without-table-rejected-writes-nothing."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-transact-write-item-without-table-rejected-writes-nothing"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Pair { done: Boolean }
type Query { unused: Pair }
type Mutation { writeBoth(a: ID!, b: ID!): Pair writeOneUntabled(a: ID!, b: ID!): Pair }
schema { query: Query mutation: Mutation }
"""

ITEM = """{%(table)s
      "operation": "PutItem",
      "key": {"pk": $util.dynamodb.toDynamoDBJson($ctx.args.%(arg)s)},
      "attributeValues": {"side": $util.dynamodb.toDynamoDBJson("%(arg)s")}
    }"""

TRANSACT = """{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    %s,
    %s
  ]
}"""

DONE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
{"done": true}"""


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


def _table(ctx, ddb, prefix, tag_list):
    """An on-demand table keyed by string ``pk``; returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag_list,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name),
                             "ResourceNotFoundException"))
    return name, arn


def _service_role(ctx, iam, prefix, actions, resources, tag_list):
    """A role AppSync assumes, allowed only ``actions`` on ``resources``."""
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=tag_list)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="access"),
                             "NoSuchEntity"))
    return arn


def _api(ctx, appsync, prefix, schema):
    """An API-key GraphQL API with ``schema`` built; returns (api_id, graphql_url, key)."""
    api = appsync.create_graphql_api(name=ctx.unique_name(prefix), authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=schema.encode())
    status = _wait(ctx, "schema creation",
                   lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"))
    assert status == "SUCCESS", f"the schema did not build: {status!r}"
    return api_id, api["uris"]["GRAPHQL"], key


def _request(table, *, name_second):
    """A two-put TransactWriteItems request; the second item names its table only if asked."""
    first = ITEM % {"table": f'\n      "table": "{table}",', "arg": "a"}
    second = ITEM % {"table": f'\n      "table": "{table}",' if name_second else "", "arg": "b"}
    return TRANSACT % (first, second)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A TransactWriteItems request whose second item names no table is refused and writes neither
    item; the identical request naming both tables writes both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transactwriteitems.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table, table_arn = _table(ctx, ddb, "sim2real-xsvc-txw-", tag_list)
    role_arn = _service_role(ctx, iam, "sim2real-xsvc-txw-", ["dynamodb:PutItem"],
                             [table_arn], tag_list)
    api_id, url, key = _api(ctx, appsync, "sim2real-xsvc-txw-", SCHEMA)
    _wait(ctx, "table ACTIVE", lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
          lambda s: s == "ACTIVE")
    appsync.create_data_source(apiId=api_id, name="rows", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, both in (("writeBoth", True), ("writeOneUntabled", False)):
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                dataSourceName="rows",
                                requestMappingTemplate=_request(table, name_second=both),
                                responseMappingTemplate=DONE)

    mutation = "mutation W($a: ID!, $b: ID!) { %s(a: $a, b: $b) { done } }"
    good = [ctx.unique_name("good-a-"), ctx.unique_name("good-b-")]
    status, body = _graphql(ctx, url, key, mutation % "writeBoth", {"a": good[0], "b": good[1]})
    assert status == 200 and not body.get("errors"), (
        f"the fully specified transaction must commit; got {status!r}: {body!r}"
    )
    assert body["data"]["writeBoth"] == {"done": True}, f"unexpected result: {body['data']!r}"
    for pk, side in zip(good, ("a", "b")):
        item = _stored(ddb, table, pk)
        assert item == {"pk": {"S": pk}, "side": {"S": side}}, (
            f"the committed transaction did not write item {side!r}: {item!r}"
        )

    bad = [ctx.unique_name("bad-a-"), ctx.unique_name("bad-b-")]
    status, body = _graphql(ctx, url, key, mutation % "writeOneUntabled",
                            {"a": bad[0], "b": bad[1]})
    assert status == 200, f"a refused resolver still answers HTTP 200; got {status!r}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for the untabled item: {body!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("MappingTemplate", "TransactPutItem requires a DynamoDB table to be provided."), (
        f"an item without a table must be refused by the request mapping; got {got!r}"
    )
    assert (body.get("data") or {}).get("writeOneUntabled") is None, (
        f"the refused transaction returned data: {body!r}"
    )
    written = {pk: _stored(ddb, table, pk) for pk in bad}
    assert written == {bad[0]: None, bad[1]: None}, (
        f"the refused transaction wrote an item: {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
