"""appsync-js-get-item-empty-key-map-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-get-item-empty-key-map-rejected"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_SDL = """
type Badge { holder: String! colour: String }
type Query { badge(holder: String!, blank: Boolean!): Badge }
schema { query: Query }
"""

# The request is identical in both modes except that blank leaves the key map with no entries.
_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const key = {};
  if (!ctx.args.blank) {
    key.holder = { S: ctx.args.holder };
  }
  return { operation: 'GetItem', key: key, consistentRead: true };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_BADGE = "query B($h: String!, $b: Boolean!) { badge(holder: $h, blank: $b) { holder colour } }"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, want: float) -> float:
    """``want`` seconds, shortened to fit the time the runner still gives the check."""
    left = ctx.time_left()
    return want if left is None else max(15.0, min(want, left - 40.0))


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _badge(ctx, url: str, key: str, holder: str, blank: bool) -> dict:
    resp = requests.post(url, json={"query": _BADGE, "variables": {"h": holder, "b": blank}},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    return resp.json()


def _refused_role(error: dict) -> bool:
    """True for the answers a just-created data source role gets until IAM has propagated it."""
    message = error.get("message") or ""
    return (error.get("errorType") == "Unauthorized" or "not authorized to perform" in message
            or message.startswith("The security token included in the request is invalid"))


def _not_yet_permitted(body: dict) -> bool:
    """True while the answer is the new role still being refused, not a resolver outcome."""
    return any(_refused_role(e) for e in body.get("errors") or [])


def _past_role_propagation(call) -> dict:
    """``call()`` repeated, with backoff and at most 10 times, while the answer is the new role
    still being refused rather than a resolver outcome; that answer can recur after a success."""
    delay = 2.0
    for _ in range(10):
        body = call()
        if not _not_yet_permitted(body):
            return body
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError(f"the data source role never became usable; last answer {body!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A GetItem request whose key map is present but empty is refused and returns no item,
    while the same request naming the partition key returns the stored item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-getitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-badges-")
    created = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "holder", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "holder", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    table_arn = created["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-badges-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-badges", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table_arn}]}))

    holder = ctx.unique_name("holder-")
    ddb.put_item(TableName=table, Item={"holder": {"S": holder}, "colour": {"S": "teal"}})

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-badges-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] == "SUCCESS":
            break
        if status["status"] == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"the schema did not reach SUCCESS: {status!r}")
        time.sleep(2)

    appsync.create_data_source(apiId=api_id, name="badges", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="badge",
                            dataSourceName="badges", kind="UNIT", runtime=_RUNTIME, code=_CODE)
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])

    control = _past_role_propagation(lambda: _badge(ctx, url, key, holder, False))
    assert control == {"data": {"badge": {"holder": holder, "colour": "teal"}}}, (
        f"GetItem naming the partition key answered {control!r}, expected the stored item")

    refused = _past_role_propagation(lambda: _badge(ctx, url, key, holder, True))
    assert refused.get("data") == {"badge": None}, (
        f"an empty key map still produced data: {refused!r}")
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {refused!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    want = ("Code", "GetItem requires a key to be provided.")
    assert got == want, f"the empty key map's error (errorType, message) is {got!r}, want {want!r}"

    again = _past_role_propagation(lambda: _badge(ctx, url, key, holder, False))
    assert again == control, f"after the refusal the keyed GetItem answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
