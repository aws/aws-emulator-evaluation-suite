"""appsync-get-helper-reads-item-through-getitem-only-role."""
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

CHECK = "appsync-get-helper-reads-item-through-getitem-only-role"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_LABEL = {"sim2real": CHECK}

_SDL = """
schema { query: Query mutation: Mutation }
type Gadget { sku: ID! label: String weight: Int parts: [String] fragile: Boolean }
type Query { gadget(sku: ID!): Gadget }
type Mutation { putGadget(sku: ID!, label: String): Gadget }
"""

_RESOLVER = """
import { util } from '@aws-appsync/utils';
import { get } from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  return get({ key: { sku: ctx.args.sku }, consistentRead: true });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_PUT_RESOLVER = """
import { util } from '@aws-appsync/utils';
import { put } from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  return put({ key: { sku: ctx.args.sku }, item: { label: ctx.args.label } });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_QUERY = "query Q($sku: ID!) { gadget(sku: $sku) { sku label weight parts fragile } }"
_PUT = "mutation P($sku: ID!, $label: String) { putGadget(sku: $sku, label: $label) { sku label } }"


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


def _signed_graphql(ctx, url, variables, query=_QUERY):
    """POST ``query`` signed with SigV4 for ``appsync``; return (status, decoded body)."""
    body = json.dumps({"query": query, "variables": variables}).encode()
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
# The role's GetItem grant, attached moments ago, can lag behind the role itself.
_GRANT_LAG = "is not authorized to perform: dynamodb:GetItem"


def _propagating(reply):
    """True while AppSync cannot yet assume the new role or use its new GetItem grant."""
    messages = [str(e.get("message", "")) for e in reply[1].get("errors") or []]
    return any(m.startswith(_SETTLING) or _GRANT_LAG in m for m in messages)


def _read(ctx, url, variables, query=_QUERY):
    """A signed request, repeated while the role is still propagating."""
    return _wait_for(ctx, lambda: _signed_graphql(ctx, url, variables, query),
                     lambda r: not _propagating(r), "the data source role becoming assumable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """get() issues a GetItem: a GetItem-only role serves an item written straight into the table,
    typed as the schema declares, and a missing key reads null until the table holds it, while
    put() on the same data source is refused for dynamodb:PutItem and writes nothing.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-gadgets-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    sku = "gx-" + table[-8:]
    ddb.put_item(TableName=table, Item={
        "sku": {"S": sku}, "label": {"S": "torque wrench"}, "weight": {"N": "42"},
        "parts": {"L": [{"S": "handle"}, {"S": "head"}]}, "fragile": {"BOOL": False},
    })

    role = ctx.unique_name("sim2real-xsvc-getonly-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="getitem-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]}))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="getitem-only"),
                         "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-get-"), authenticationType="AWS_IAM", tags=_LABEL,
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    status = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                       lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    appsync.create_data_source(
        apiId=api_id, name="gadgets", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="gadget", dataSourceName="gadgets",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_RESOLVER,
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="putGadget", dataSourceName="gadgets",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_PUT_RESOLVER,
    )

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    want = {"sku": sku, "label": "torque wrench", "weight": 42, "parts": ["handle", "head"],
            "fragile": False}
    status_code, body = _read(ctx, url, {"sku": sku})
    assert status_code == 200 and not body.get("errors"), (
        f"a GetItem-only read through get() answered HTTP {status_code}: {body!r}"
    )
    assert body["data"]["gadget"] == want, f"get() returned {body['data']['gadget']!r}, want {want!r}"

    absent = sku + "-absent"
    status_code, body = _read(ctx, url, {"sku": absent})
    assert status_code == 200, f"a read of a missing key answered HTTP {status_code}: {body!r}"
    assert body == {"data": {"gadget": None}}, f"a missing key must read null, got {body!r}"

    status_code, body = _read(ctx, url, {"sku": absent, "label": "socket set"}, _PUT)
    assert status_code == 200, f"a put() under the GetItem-only role answered HTTP {status_code}: {body!r}"
    assert body.get("data") == {"putGadget": None}, f"a refused put() must null its field, got {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"a refused put() must carry one error, got {body!r}"
    assert errors[0].get("path") == ["putGadget"], f"the refusal must name putGadget, got {errors[0]!r}"
    assert errors[0].get("errorType") == "DynamoDB:DynamoDbException", (
        f"a PutItem the role does not allow must surface as DynamoDB:DynamoDbException, got {errors[0]!r}"
    )
    assert "dynamodb:PutItem" in str(errors[0].get("message", "")), (
        f"the refusal must name dynamodb:PutItem, got {errors[0]!r}"
    )
    stored = ddb.get_item(TableName=table, Key={"sku": {"S": absent}}, ConsistentRead=True)
    assert "Item" not in stored, f"the refused put() must write nothing, the table holds {stored!r}"

    ddb.put_item(TableName=table, Item={"sku": {"S": absent}, "label": {"S": "socket set"}})
    status_code, body = _read(ctx, url, {"sku": absent})
    assert status_code == 200 and body == {"data": {"gadget": {
        "sku": absent, "label": "socket set", "weight": None, "parts": None, "fragile": None}}}, (
        f"the key written straight into the table must read through get(), got HTTP {status_code}: {body!r}"
    )

    ddb.update_item(TableName=table, Key={"sku": {"S": sku}},
                    UpdateExpression="SET weight = :w", ExpressionAttributeValues={":w": {"N": "43"}})
    status_code, body = _signed_graphql(ctx, url, {"sku": sku})
    assert status_code == 200 and body == {"data": {"gadget": {**want, "weight": 43}}}, (
        f"a consistent get() right after the table write answered HTTP {status_code}: {body!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
