"""batch-put-request-carrying-condition-rejected-and-writes-nothing."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-request-carrying-condition-rejected-and-writes-nothing"
GROUP = "js-batch-requests"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { health: String }
type Mutation {
  storePlain(id: String!): String
  storeGuarded(id: String!): String
}
schema { query: Query mutation: Mutation }
"""

# The same BatchPutItem request object, once bare and once with a condition block added.
HANDLER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const req = {
    operation: 'BatchPutItem',
    tables: { '%TABLE%': [util.dynamodb.toMapValues({ id: ctx.args.id, origin: 'batch' })] },
  };
  %EXTRA%
  return req;
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data['%TABLE%'][0].id;
}
"""

CONDITION = "req.condition = { expression: 'attribute_not_exists(id)' };"


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return call


def _make_table(ctx: Any, ddb: Any) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-bput-")
    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _make_role(ctx: Any, iam: Any, table_arn: str) -> str:
    """A role AppSync assumes, with an inline grant on the one table."""
    name = ctx.unique_name("sim2real-xsvc-bput-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["dynamodb:BatchWriteItem", "dynamodb:PutItem"], "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="writes", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="writes"), "NoSuchEntity"))
    return arn


def _make_api(ctx: Any, appsync: Any) -> tuple[str, str, str]:
    """An API-key GraphQL API with SCHEMA active; returns its id, GraphQL URL and key."""
    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bput-api-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, expires=int(time.time()) + 2 * 86400)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300.0) - 60))
    status: dict = {}
    while time.monotonic() < deadline:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return api_id, api["uris"]["GRAPHQL"], key
        assert status["status"] != "FAILED", f"schema creation failed: {status!r}"
        time.sleep(2)
    raise AssertionError(f"schema did not become active: {status!r}")


def _attach(ctx: Any, appsync: Any, api_id: str, field: str, code: str) -> None:
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="writes",
                            kind="UNIT", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=code)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName=field), "NotFoundException"))


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _post(ctx: Any, url: str, key: str, query: str, variables: dict) -> dict:
    """One GraphQL request to the published endpoint, authenticated by the API key."""
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(ctx.endpoint_url(url), data=body, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "body": exc.read().decode(errors="replace")}


def _until_role_usable(ctx: Any, url: str, key: str, query: str, variables: dict) -> dict:
    """Send ``query``, resending while the new role cannot yet be assumed by AppSync."""
    answer: dict = {}
    for attempt in range(10):
        answer = _post(ctx, url, key, query, variables)
        text = json.dumps(answer.get("errors") or []).lower()
        if "assume" not in text and "not authorized" not in text:
            return answer
        if (ctx.time_left() or 300.0) < 30:
            break
        time.sleep(min(2 * 2 ** attempt, 16, max(1.0, (ctx.time_left() or 300.0) - 30)))
    return answer


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """A BatchPutItem request object takes no condition expression: the one carrying a condition
    is refused and stores nothing, while the identical request without it writes its item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-put-item.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(apiId=api_id, name="writes", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="writes"), "NotFoundException"))
    code = HANDLER.replace("%TABLE%", table)
    _attach(ctx, appsync, api_id, "storePlain", code.replace("%EXTRA%", ""))
    _attach(ctx, appsync, api_id, "storeGuarded", code.replace("%EXTRA%", CONDITION))

    def stored(item_id: str) -> dict | None:
        return ddb.get_item(TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True).get("Item")

    plain_id, guarded_id = ctx.unique_name("plain-"), ctx.unique_name("guarded-")
    ok = _until_role_usable(ctx, url, key, "mutation P($id: String!) { storePlain(id: $id) }", {"id": plain_id})
    assert ok.get("data") == {"storePlain": plain_id} and not ok.get("errors"), (
        f"the batch put without a condition answered {ok!r}")
    assert stored(plain_id) == {"id": {"S": plain_id}, "origin": {"S": "batch"}}, (
        f"the unconditioned batch put stored {stored(plain_id)!r}")

    refused = _post(ctx, url, key, "mutation G($id: String!) { storeGuarded(id: $id) }", {"id": guarded_id})
    errors = refused.get("errors") or []
    got = [(e.get("errorType"), e.get("message")) for e in errors]
    assert got == [("Code", "Unsupported element '$[condition]'.")], f"the batch put carrying a condition answered {refused!r}"
    assert refused.get("data") == {"storeGuarded": None}, f"refused mutation returned data {refused.get('data')!r}"
    assert stored(guarded_id) is None, f"the refused batch put still stored {stored(guarded_id)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
