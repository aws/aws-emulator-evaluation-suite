"""data-source-name-reuse-rejected-keeps-dynamodb-config."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-source-name-reuse-rejected-keeps-dynamodb-config"
GROUP = "data-sources"
SERVICES = ["appsync", "dynamodb"]

_SDL = "type Shelf { shelfId: ID! title: String } type Query { shelf(shelfId: ID!): Shelf }"

_GET_ITEM = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ shelfId: ctx.args.shelfId }) };
}
export function response(ctx) {
  return ctx.result;
}
"""


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _cleanup(undo, *gone_codes):
    """Cleanup callable for ``undo``; only the given not-found codes are tolerated."""

    def act():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return act


def _drop_table(ddb, table):
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(TableName=table,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _drop_role(iam, role):
    iam.delete_role_policy(RoleName=role, PolicyName="read-shelf")
    iam.delete_role(RoleName=role)


def _query(ctx, url, shelf_id):
    """SigV4-signed ``shelf(shelfId)`` GraphQL POST; returns (status, decoded body)."""
    env = ctx.subprocess_env()
    akid = env.get("AWS_ACCESS_KEY_ID")
    assert akid, "ctx.subprocess_env() holds no access key to sign the GraphQL query"
    creds = Credentials(akid, env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    doc = {"query": "query S($id: ID!) { shelf(shelfId: $id) { shelfId title } }",
           "variables": {"id": shelf_id}}
    raw = json.dumps(doc).encode()
    dial = ctx.endpoint_url(url)
    signing = AWSRequest(method="POST", url=dial, data=raw,
                         headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signing)
    req = urllib.request.Request(dial, data=raw, method="POST", headers=dict(signing.headers))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _shelf_until(ctx, url, shelf_id, want):
    """Query until the resolver serves ``want``; the data-source role propagates asynchronously."""
    last = None
    for attempt in range(10):
        last = _query(ctx, url, shelf_id)
        assert last[0] < 500, f"the GraphQL endpoint answered a server error: {last!r}"
        if last == (200, {"data": {"shelf": want}}):
            return
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"shelf({shelf_id!r}) never served {want!r}; last answer {last!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "concern:data-plane", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A DynamoDB data source reads back member for member and serves its table's item; a second
    CreateDataSource with its name is refused and leaves its configuration and reads unchanged.
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-shelves-")
    created_table = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "shelfId", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "shelfId", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(_cleanup(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ddb.put_item(TableName=table, Item={"shelfId": {"S": "s-1"}, "title": {"S": "Field Notes"}})

    role = ctx.unique_name("sim2real-shelfrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-shelf", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem"],
            "Resource": created_table["TableArn"]}]}))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-dsreuse-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_cleanup(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    for attempt in range(20):
        status = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if status in ("SUCCESS", "FAILED"):
            break
        time.sleep(min(2 ** attempt, 10))
    assert status == "SUCCESS", f"the schema ended as {status!r}"

    config = {"tableName": table, "awsRegion": ctx.region, "useCallerCredentials": False,
              "versioned": False}
    sent = {"name": "shelfTable", "description": "shelves keyed by shelfId",
            "type": "AMAZON_DYNAMODB", "serviceRoleArn": role_arn, "dynamodbConfig": config,
            "metricsConfig": "DISABLED"}
    appsync.create_data_source(apiId=api_id, **sent)
    stored = appsync.get_data_source(apiId=api_id, name="shelfTable")["dataSource"]
    mismatched = sorted(k for k in sent if stored.get(k) != sent[k])
    assert mismatched == [], (
        f"GetDataSource differs from the create on {mismatched!r}: "
        f"{ {k: stored.get(k) for k in mismatched}!r}")

    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="shelf", dataSourceName="shelfTable",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_GET_ITEM,
    )
    url = api["uris"]["GRAPHQL"]
    _shelf_until(ctx, url, "s-1", {"shelfId": "s-1", "title": "Field Notes"})

    got = _refused(lambda: appsync.create_data_source(
        apiId=api_id, name="shelfTable", type="NONE", description="a different source"))
    assert got == ("BadRequestException", "Data source with name shelfTable already exists"), (
        f"reusing the data-source name gave {got!r}")

    after = appsync.get_data_source(apiId=api_id, name="shelfTable")["dataSource"]
    assert after == stored, f"the refused create changed the data source to {after!r}"
    _shelf_until(ctx, url, "s-1", {"shelfId": "s-1", "title": "Field Notes"})

    other = appsync.create_data_source(apiId=api_id, name="shelfTableNone", type="NONE",
                                       description="a different source")["dataSource"]
    assert (other["name"], other["type"]) == ("shelfTableNone", "NONE"), (
        f"the neighbour name created {other!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
