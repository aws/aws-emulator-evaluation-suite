"""appsync-vtl-get-item-decodes-each-dynamodb-type-to-json."""
from __future__ import annotations

import base64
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

CHECK = "appsync-vtl-get-item-decodes-each-dynamodb-type-to-json"
GROUP = "vtl-type-system"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { record(ref: ID!): AWSJSON }
schema { query: Query }
"""

REQUEST = """{
  "version": "2018-05-29",
  "operation": "GetItem",
  "key": { "ref": $util.dynamodb.toDynamoDBJson($ctx.args.ref) },
  "consistentRead": true
}
"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)
"""

READ = "query Read($ref: ID!) { record(ref: $ref) }"

PAYLOAD = bytes([0, 255, 104, 105])
CHUNKS = (bytes([1]), bytes([2, 3]))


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


def _tls(verify: Any) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _query(ctx: Any, url: str, ref: str) -> dict:
    """Send the signed record query to the published GraphQL endpoint; the decoded body."""
    target = ctx.endpoint_url(url)
    body = json.dumps({"query": READ, "variables": {"ref": ref}})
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


def _query_once_role_works(ctx: Any, url: str, ref: str) -> dict:
    """The first query, re-sent (at most 8 times) only while the new role cannot yet be used."""
    end = time.monotonic() + _budget(ctx, 120.0)
    answer: dict = {}
    for attempt in range(8):
        answer = _query(ctx, url, ref)
        text = json.dumps(answer.get("errors") or []).lower()
        if "not authorized" not in text and "assume" not in text and "security token" not in text:
            return answer
        if time.monotonic() > end:
            break
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    return answer


def _wire(ctx: Any) -> tuple[Any, str, str]:
    """A table, a role AppSync assumes to read it, and a signed API whose record field gets one item."""
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-types-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "ref", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ref", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-types-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-one", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-one"), "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-types-api-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _budget(ctx, 120.0)
    status: dict = {}
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            break
        if status["status"] == "FAILED" or time.monotonic() > end:
            raise AssertionError(f"schema did not become active; last status {status!r}")
        time.sleep(2)

    appsync.create_data_source(apiId=api_id, name="records", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="records"), "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="record", dataSourceName="records",
                            kind="UNIT", requestMappingTemplate=REQUEST, responseMappingTemplate=RESPONSE)
    ctx.on_cleanup(_teardown(lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="record"),
                             "NotFoundException"))
    return ddb, table, api["uris"]["GRAPHQL"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """An item written straight to DynamoDB reads back through a VTL GetItem resolver with each type
    decoded on its own: numbers as numbers, sets as lists, binary as base64 and nested values recursively.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-typed-values-responses.html
    """
    ddb, table, url = _wire(ctx)
    ddb.put_item(TableName=table, Item={
        "ref": {"S": "r-1"},
        "title": {"S": "Quarterly ledger"},
        "count": {"N": "42"},
        "ratio": {"N": "-4.5"},
        "open": {"BOOL": True},
        "nothing": {"NULL": True},
        "labels": {"SS": ["red", "blue"]},
        "scores": {"NS": ["3", "1.5"]},
        "blob": {"B": PAYLOAD},
        "blobs": {"BS": list(CHUNKS)},
        "mixed": {"L": [{"S": "x"}, {"N": "7"}, {"SS": ["p", "q"]}, {"BOOL": False}, {"NULL": True}]},
        "meta": {"M": {"owner": {"S": "Jane Doe"}, "depth": {"N": "2"}, "flags": {"L": [{"BOOL": True}]}}},
    })

    answer = _query_once_role_works(ctx, url, "r-1")
    assert not answer.get("errors"), f"the GetItem resolver answered errors: {answer!r}"
    raw = answer["data"]["record"]
    assert isinstance(raw, str), f"the AWSJSON field came back as {type(raw).__name__}: {raw!r}"
    got = json.loads(raw)

    # Sets carry no order, so they are compared sorted; everything else is compared as decoded.
    labels, scores, blobs = sorted(got.pop("labels")), sorted(got.pop("scores")), sorted(got.pop("blobs"))
    mixed_set = sorted(got["mixed"][2])
    got["mixed"][2] = "<set>"
    assert labels == ["blue", "red"], f"the string set decoded to {labels!r}"
    assert scores == [1.5, 3] and all(not isinstance(s, str) for s in scores), (
        f"the number set decoded to {scores!r}"
    )
    assert blobs == sorted(base64.b64encode(c).decode() for c in CHUNKS), f"the binary set decoded to {blobs!r}"
    assert mixed_set == ["p", "q"], f"the string set inside the list decoded to {mixed_set!r}"
    assert got == {
        "ref": "r-1",
        "title": "Quarterly ledger",
        "count": 42,
        "ratio": -4.5,
        "open": True,
        "nothing": None,
        "blob": base64.b64encode(PAYLOAD).decode(),
        "mixed": ["x", 7, "<set>", False, None],
        "meta": {"owner": "Jane Doe", "depth": 2, "flags": [True]},
    }, f"the item decoded to {got!r}"
    kinds = {k: type(got[k]).__name__ for k in ("count", "ratio", "open")}
    assert kinds == {"count": "int", "ratio": "float", "open": "bool"}, f"the scalar JSON types were {kinds!r}"

    absent = _query(ctx, url, "r-missing")
    assert absent == {"data": {"record": None}}, f"a GetItem of a key with no item answered {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
