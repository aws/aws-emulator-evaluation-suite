"""appsync-update-list-item-replaces-one-index-and-appends-past-the-end."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-update-list-item-replaces-one-index-and-appends-past-the-end"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
schema { query: Query mutation: Mutation }
type Crate { id: ID! stops: [String] carrier: String }
type Query { crate(id: ID!): Crate }
type Mutation { setStop(id: ID!, index: Int!, stop: String!): Crate }
"""

_SET_STOP = """
import { util } from '@aws-appsync/utils';
import { update, operations } from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  const { id, index, stop } = ctx.args;
  return update({ key: { id }, update: { stops: [operations.updateListItem(stop, index)] } });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_MUTATION = (
    "mutation M($id: ID!, $index: Int!, $stop: String!) "
    "{ setStop(id: $id, index: $index, stop: $stop) { id stops carrier } }"
)


def _gone(undo, *missing):
    """Cleanup that raises on a failed delete unless the error says the resource is already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _wait_for(ctx, probe, done, what, cap_s=120.0):
    """Read ``probe()`` every 2 s until ``done`` holds; raise naming the last read otherwise."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(1.0, min(cap_s, left - 5.0))
    end = time.monotonic() + limit
    seen = None
    while True:
        seen = probe()
        if done(seen):
            return seen
        if time.monotonic() >= end:
            raise AssertionError(f"{what} did not happen within {limit:.0f}s; last read {seen!r}")
        time.sleep(2)


def _signing_keys(ctx):
    """The keys the check's clients sign with, as ``ctx.subprocess_env()`` hands them to a tool."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no keys to sign the GraphQL request with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN"))


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        unchecked = ssl.create_default_context()
        unchecked.check_hostname = False
        unchecked.verify_mode = ssl.CERT_NONE
        return unchecked
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_signed(ctx, url, variables):
    """POST the mutation signed with SigV4 for ``appsync``; return (status, decoded body)."""
    body = json.dumps({"query": _MUTATION, "variables": variables}).encode()
    unsigned = AWSRequest(method="POST", url=url, data=body,
                          headers={"content-type": "application/json"})
    keys = _signing_keys(ctx)
    SigV4Auth(keys, "appsync", ctx.region).add_auth(unsigned)
    req = urllib.request.Request(url, data=body, method="POST", headers=dict(unsigned.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


# What AppSync answers while a role created moments ago is not yet usable everywhere.
_SETTLING = ("Unable to assume role ", "The security token included in the request is invalid.")


def _role_settling(reply):
    """True while AppSync still cannot assume the just-created role (IAM propagation)."""
    return any(str(e.get("message", "")).startswith(_SETTLING)
               for e in reply[1].get("errors") or [])


def _mutate(ctx, url, variables):
    """A signed mutation, sent again only while the role is still propagating."""
    return _wait_for(ctx, lambda: _post_signed(ctx, url, variables),
                     lambda r: not _role_settling(r), "the data source role becoming assumable")


def _stops(ddb, table, crate_id):
    item = ddb.get_item(TableName=table, Key={"id": {"S": crate_id}}, ConsistentRead=True)["Item"]
    return [v["S"] for v in item["stops"]["L"]], item["carrier"]["S"]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """operations.updateListItem(value, index) rewrites only that list index in DynamoDB, leaves
    other attributes alone, and an index past the end appends the value as DynamoDB SET does.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-crates-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    crate_id = "crate-" + table[-6:]
    ddb.put_item(TableName=table, Item={
        "id": {"S": crate_id}, "carrier": {"S": "northline"},
        "stops": {"L": [{"S": "depot"}, {"S": "harbor"}, {"S": "mill"}]},
    })

    role = ctx.unique_name("sim2real-xsvc-listupd-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="update-crates", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": table_arn}]}))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="update-crates"),
                         "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-listupd-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    status = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                       lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    appsync.create_data_source(
        apiId=api_id, name="crates", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="setStop", dataSourceName="crates",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_SET_STOP,
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    code, body = _mutate(ctx, url, {"id": crate_id, "index": 1, "stop": "quarry"})
    assert code == 200 and not body.get("errors"), f"setStop at index 1 answered {code}: {body!r}"
    assert body["data"]["setStop"] == {
        "id": crate_id, "stops": ["depot", "quarry", "mill"], "carrier": "northline",
    }, f"setStop at index 1 returned {body['data']['setStop']!r}"
    stops, carrier = _stops(ddb, table, crate_id)
    assert stops == ["depot", "quarry", "mill"], f"the table holds stops {stops!r} after index 1"
    assert carrier == "northline", f"an attribute outside the update changed to {carrier!r}"

    code, body = _mutate(ctx, url, {"id": crate_id, "index": 7, "stop": "terminal"})
    assert code == 200 and not body.get("errors"), f"setStop at index 7 answered {code}: {body!r}"
    stops, carrier = _stops(ddb, table, crate_id)
    assert stops == ["depot", "quarry", "mill", "terminal"], (
        f"an index past the end must append once; the table holds {stops!r}"
    )
    assert body["data"]["setStop"]["stops"] == stops, (
        f"the mutation returned {body['data']['setStop']!r} but the table holds {stops!r}"
    )
    assert carrier == "northline", f"an attribute outside the update changed to {carrier!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
