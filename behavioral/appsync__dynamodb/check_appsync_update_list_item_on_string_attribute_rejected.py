"""appsync-update-list-item-on-string-attribute-rejected."""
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

CHECK = "appsync-update-list-item-on-string-attribute-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
schema { query: Query mutation: Mutation }
type Crate { id: ID! stops: [String] carrier: String }
type Query { crate(id: ID!): Crate }
type Mutation { setEntry(id: ID!, attr: String!, index: Int!, stop: String!): Crate }
"""

_SET_ENTRY = """
import { util } from '@aws-appsync/utils';
import { update, operations } from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  const { id, attr, index, stop } = ctx.args;
  return update({ key: { id }, update: { [attr]: [operations.updateListItem(stop, index)] } });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_MUTATION = (
    "mutation M($id: ID!, $attr: String!, $index: Int!, $stop: String!) "
    "{ setEntry(id: $id, attr: $attr, index: $index, stop: $stop) { id stops carrier } }"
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


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """operations.updateListItem on a string attribute is refused by DynamoDB as an invalid document
    path, surfaced as a GraphQL field error, and the item is unchanged; the same call on a list works.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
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

    role = ctx.unique_name("sim2real-xsvc-listbad-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="update-entries", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": table_arn}]}))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="update-entries"),
                         "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-listbad-"), authenticationType="AWS_IAM",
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
        apiId=api_id, typeName="Mutation", fieldName="setEntry", dataSourceName="crates",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_SET_ENTRY,
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    code, body = _mutate(ctx, url, {"id": crate_id, "attr": "stops", "index": 0, "stop": "yard"})
    assert code == 200 and not body.get("errors"), f"the list control answered {code}: {body!r}"
    stops, carrier = _stops(ddb, table, crate_id)
    assert stops == ["yard", "harbor", "mill"], f"the list control left stops {stops!r}"

    code, body = _mutate(ctx, url, {"id": crate_id, "attr": "carrier", "index": 0, "stop": "yard"})
    assert code == 200, f"the refused update answered HTTP {code}: {body!r}"
    assert body.get("data") == {"setEntry": None}, f"the refused update returned data {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one field error, got {errors!r}"
    # AppSync appends DynamoDB's status and request id to the message; the id varies per call.
    reason, marker, _ = str(errors[0].get("message")).partition(
        " (Service: DynamoDb, Status Code: 400, Request ID: ")
    got = (errors[0].get("errorType"), reason, bool(marker), errors[0].get("path"))
    assert got == (
        "DynamoDB:DynamoDbException",
        "The document path provided in the update expression is invalid for update",
        True,
        ["setEntry"],
    ), f"the refusal differs: {errors[0]!r}"

    stops, carrier = _stops(ddb, table, crate_id)
    assert (stops, carrier) == (["yard", "harbor", "mill"], "northline"), (
        f"a refused update changed the item to stops={stops!r} carrier={carrier!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
