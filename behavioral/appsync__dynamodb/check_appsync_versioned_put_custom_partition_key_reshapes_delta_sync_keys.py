"""appsync-versioned-put-custom-partition-key-reshapes-delta-sync-keys."""
from __future__ import annotations

import datetime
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

CHECK = "appsync-versioned-put-custom-partition-key-reshapes-delta-sync-keys"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
schema { query: Query mutation: Mutation }
type Ticket { owner: ID! id: ID! title: String _version: Int _lastChangedAt: AWSTimestamp }
type Query { ticket(owner: ID!, id: ID!): Ticket }
type Mutation {
  fileTicket(owner: ID!, id: ID!, title: String!): Ticket
  fileOwnedTicket(owner: ID!, id: ID!, title: String!): Ticket
}
"""

_PLAIN = """
import { util } from '@aws-appsync/utils';
import { put } from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  const { owner, id, title } = ctx.args;
  return put({ key: { owner, id }, item: { title } });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

# The same put with customPartitionKey naming the base table's partition key column.
_OWNED = _PLAIN.replace("item: { title } }", "item: { title }, customPartitionKey: 'owner' }")

_FILE = (
    "mutation F($owner: ID!, $id: ID!, $title: String!) "
    "{ fileTicket(owner: $owner, id: $id, title: $title) { owner id title _version _lastChangedAt } }"
)
_FILE_OWNED = _FILE.replace("fileTicket(", "fileOwnedTicket(").replace("mutation F", "mutation G")
_SYNC = {"conflictDetection": "VERSION", "conflictHandler": "OPTIMISTIC_CONCURRENCY"}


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


def _post_signed(ctx, url, document, variables):
    """POST a GraphQL document signed with SigV4 for ``appsync``; return (status, decoded body)."""
    body = json.dumps({"query": document, "variables": variables}).encode()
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
    """True while the just-created role or its just-attached policy is not yet in force (IAM
    propagation); the policy grants PutItem, so a PutItem denial means it has not propagated."""
    return any(str(e.get("message", "")).startswith(_SETTLING)
               or "is not authorized to perform: dynamodb:PutItem" in str(e.get("message", ""))
               for e in reply[1].get("errors") or [])


def _mutate(ctx, url, document, variables):
    """A signed mutation, sent again only while the role is still propagating."""
    return _wait_for(ctx, lambda: _post_signed(ctx, url, document, variables),
                     lambda r: not _role_settling(r), "the data source role becoming assumable")


def _table(ctx, ddb, name, hash_key, range_key):
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": hash_key, "AttributeType": "S"},
                              {"AttributeName": range_key, "AttributeType": "S"}],
        KeySchema=[{"AttributeName": hash_key, "KeyType": "HASH"},
                   {"AttributeName": range_key, "KeyType": "RANGE"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _delta_rows(ddb, table):
    rows, start = [], {}
    while True:
        page = ddb.scan(TableName=table, ConsistentRead=True, **start)
        rows.extend({k: next(iter(v.values())) for k, v in item.items()} for item in page["Items"])
        if "LastEvaluatedKey" not in page:
            return rows
        start = {"ExclusiveStartKey": page["LastEvaluatedKey"]}


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On a versioned data source a put with customPartitionKey logs its delta entry under
    ds_pk <source>:<date>:<partition key> and ds_sk <time>:<sort key>:<version>; a plain put does not.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/versioned-data-sources.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    base = ctx.unique_name("sim2real-xsvc-tickets-")
    delta = ctx.unique_name("sim2real-xsvc-ticketlog-")
    base_arn = _table(ctx, ddb, base, "owner", "id")
    delta_arn = _table(ctx, ddb, delta, "ds_pk", "ds_sk")

    role = ctx.unique_name("sim2real-xsvc-delta-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="versioned-tables", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                                  "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
                       "Resource": [base_arn, f"{base_arn}/*", delta_arn, f"{delta_arn}/*"]}]}))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="versioned-tables"),
                         "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-delta-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    status = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                       lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    source = "Tickets"
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region, "versioned": True,
                        "deltaSyncConfig": {"baseTableTTL": 60, "deltaSyncTableName": delta,
                                            "deltaSyncTableTTL": 60}},
    )
    for field, code in (("fileTicket", _PLAIN), ("fileOwnedTicket", _OWNED)):
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName=source,
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=code, syncConfig=_SYNC,
        )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    code, plain = _mutate(ctx, url, _FILE, {"owner": "ops", "id": "t-100", "title": "plain"})
    assert code == 200 and not plain.get("errors"), f"the plain put answered {code}: {plain!r}"
    code, owned = _mutate(ctx, url, _FILE_OWNED, {"owner": "ops", "id": "t-200", "title": "owned"})
    assert code == 200 and not owned.get("errors"), f"the owned put answered {code}: {owned!r}"

    rows = _wait_for(ctx, lambda: _delta_rows(ddb, delta), lambda r: len(r) >= 2,
                     "two delta sync entries")
    by_id = {row["id"]: row for row in rows}
    assert set(by_id) == {"t-100", "t-200"}, f"the delta table holds entries for {sorted(by_id)!r}"

    for reply, item_id, custom in ((plain["data"]["fileTicket"], "t-100", False),
                                   (owned["data"]["fileOwnedTicket"], "t-200", True)):
        assert reply["_version"] == 1, f"a first put of {item_id} returned version {reply!r}"
        changed_ms = reply["_lastChangedAt"]
        when = datetime.datetime.fromtimestamp(changed_ms / 1000, tz=datetime.timezone.utc)
        day = when.strftime("%Y-%m-%d")
        clock = f"{when.strftime('%H:%M:%S')}.{changed_ms % 1000:03d}"
        if custom:
            want_pk, want_sk = f"{base}:{day}:ops", f"{clock}:{item_id}:1"
        else:
            want_pk, want_sk = f"{base}:{day}", f"{clock}:{item_id}:ops:1"
        row = by_id[item_id]
        got = (row["ds_pk"], row["ds_sk"], row["_version"], row["_lastChangedAt"], row["_ttl"])
        want = (want_pk, want_sk, "1", str(changed_ms), str(changed_ms // 1000 + 60 * 60))
        assert got == want, (
            f"delta entry of {item_id} (customPartitionKey={custom}) has (ds_pk, ds_sk, _version, "
            f"_lastChangedAt, _ttl) {got!r}, want {want!r}"
        )
        assert (row["owner"], row["title"]) == ("ops", reply["title"]), (
            f"delta entry of {item_id} does not carry the item's attributes: {row!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
