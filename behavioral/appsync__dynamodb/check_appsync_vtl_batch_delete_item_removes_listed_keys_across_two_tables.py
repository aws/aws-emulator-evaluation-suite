"""appsync-vtl-batch-delete-item-removes-listed-keys-across-two-tables."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-batch-delete-item-removes-listed-keys-across-two-tables"
GROUP = "vtl-batch-operations"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
input LineRef { member: String! line: String! }
type Query { noop: String }
type Mutation { purge(members: [String!]!, lines: [LineRef!]!): AWSJSON }
schema { query: Query mutation: Mutation }
"""

# Builds one key list per table from the arguments, in the order the caller gave them.
REQUEST = """#set($memberKeys = [])
#foreach($m in $ctx.args.members)
  $util.qr($memberKeys.add({"member": $util.dynamodb.toDynamoDB($m)}))
#end
#set($lineKeys = [])
#foreach($l in $ctx.args.lines)
  $util.qr($lineKeys.add({"member": $util.dynamodb.toDynamoDB($l.member), "line": $util.dynamodb.toDynamoDB($l.line)}))
#end
{
  "version": "2018-05-29",
  "operation": "BatchDeleteItem",
  "tables": {
    "@MEMBERS@": $util.toJson($memberKeys),
    "@LINES@": $util.toJson($lineKeys)
  }
}
"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)
"""

PURGE = "mutation Purge($m: [String!]!, $l: [LineRef!]!) { purge(members: $m, lines: $l) }"


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _budget(ctx: Any, cap: float) -> float:
    """A wait bound inside what the runner still allows, never below a small floor."""
    left = ctx.time_left()
    return max(5.0, min(cap, (cap if left is None else left) - 30.0))


def _make_table(ctx: Any, ddb: Any, keys: list[str]) -> tuple[str, str]:
    """An on-demand table whose string key is ``keys`` (partition first, then sort)."""
    name = ctx.unique_name("sim2real-xsvc-bdel2-")
    arn = ddb.create_table(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in zip(keys, ("HASH", "RANGE"))],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _service_role(ctx: Any, iam: Any, table_arns: list[str]) -> str:
    """A role AppSync may assume, allowed BatchWriteItem on the two tables."""
    name = ctx.unique_name("sim2real-xsvc-bdel2-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["dynamodb:BatchWriteItem"], "Resource": table_arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="batch-delete", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-delete"),
                             "NoSuchEntity"))
    return arn


def _signed_api(ctx: Any, appsync: Any) -> tuple[str, str]:
    """A SigV4-authorized GraphQL API carrying SCHEMA; returns its id and GraphQL URL."""
    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bdel2-api-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _budget(ctx, 120.0)
    status: dict = {}
    while time.monotonic() < end:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return api_id, api["uris"]["GRAPHQL"]
        if status["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {status.get('details')!r}")
        time.sleep(2)
    raise AssertionError(f"schema did not become active; last status {status!r}")


def _tls(verify: Any) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx: Any, url: str, variables: dict) -> dict:
    """One SigV4-signed GraphQL request to the published endpoint; the decoded JSON body."""
    target = ctx.endpoint_url(url)
    body = json.dumps({"query": PURGE, "variables": variables})
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=target, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    http = urllib.request.Request(target, data=body.encode(), method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(http, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, **json.loads(exc.read() or b"{}")}


def _settled_post(ctx: Any, url: str, variables: dict) -> dict:
    """The first request, re-sent (at most 8 times) only while the new role cannot yet be used."""
    end = time.monotonic() + _budget(ctx, 120.0)
    answer: dict = {}
    for attempt in range(8):
        answer = _post(ctx, url, variables)
        text = json.dumps(answer.get("errors") or []).lower()
        if "not authorized" not in text and "assume" not in text and "security token" not in text:
            return answer
        if time.monotonic() > end:
            break
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    return answer


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """A VTL BatchDeleteItem naming two tables deletes exactly the listed keys from each, returns
    each table's keys in request order with no unprocessed keys, and leaves unlisted items in place.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-batch-delete-item.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    members, members_arn = _make_table(ctx, ddb, ["member"])
    lines, lines_arn = _make_table(ctx, ddb, ["member", "line"])
    role = _service_role(ctx, iam, [members_arn, lines_arn])
    api_id, url = _signed_api(ctx, appsync)

    appsync.create_data_source(apiId=api_id, name="members", type="AMAZON_DYNAMODB", serviceRoleArn=role,
                               dynamodbConfig={"tableName": members, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="members"),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="purge", dataSourceName="members", kind="UNIT",
        requestMappingTemplate=REQUEST.replace("@MEMBERS@", members).replace("@LINES@", lines),
        responseMappingTemplate=RESPONSE,
    )
    ctx.on_cleanup(_teardown(lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation",
                                                             fieldName="purge"), "NotFoundException"))

    for m in ("m-zed", "m-amy", "m-kim"):
        ddb.put_item(TableName=members, Item={"member": {"S": m}, "plan": {"S": "basic"}})
    for m, ln in (("m-amy", "l-1"), ("m-amy", "l-2"), ("m-kim", "l-1")):
        ddb.put_item(TableName=lines, Item={"member": {"S": m}, "line": {"S": ln}, "qty": {"N": "3"}})

    answer = _settled_post(ctx, url, {"m": ["m-zed", "m-amy"], "l": [{"member": "m-amy", "line": "l-2"}]})
    assert not answer.get("errors"), f"the two-table batch delete answered errors: {answer!r}"
    raw = answer["data"]["purge"]
    assert isinstance(raw, str), f"the AWSJSON field came back as {type(raw).__name__}: {raw!r}"
    result = json.loads(raw)
    assert result["data"] == {members: [{"member": "m-zed"}, {"member": "m-amy"}],
                              lines: [{"member": "m-amy", "line": "l-2"}]}, (
        f"the deleted keys per table were {result['data']!r}"
    )
    assert result["unprocessedKeys"] == {members: [], lines: []}, (
        f"the batch reported unprocessed keys {result['unprocessedKeys']!r}"
    )

    def present(table: str, key: dict) -> bool:
        return "Item" in ddb.get_item(TableName=table, Key=key, ConsistentRead=True)

    left_members = sorted(m for m in ("m-zed", "m-amy", "m-kim") if present(members, {"member": {"S": m}}))
    assert left_members == ["m-kim"], f"members left after the batch delete: {left_members!r}"
    left_lines = sorted(
        f"{m}/{ln}" for m, ln in (("m-amy", "l-1"), ("m-amy", "l-2"), ("m-kim", "l-1"))
        if present(lines, {"member": {"S": m}, "line": {"S": ln}})
    )
    assert left_lines == ["m-amy/l-1", "m-kim/l-1"], f"lines left after the batch delete: {left_lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
