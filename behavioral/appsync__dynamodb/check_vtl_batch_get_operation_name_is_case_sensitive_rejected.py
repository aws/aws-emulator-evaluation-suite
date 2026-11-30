"""vtl-batch-get-operation-name-is-case-sensitive-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-batch-get-operation-name-is-case-sensitive-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Slot { owner: String! slot: String! note: String }
type Query {
  slotsExact(owner: String!, slots: [String!]!): [Slot]
  slotsLowered(owner: String!, slots: [String!]!): [Slot]
}
schema { query: Query }
"""

# OPERATION and TABLE_NAME are filled in per resolver; the template is otherwise identical.
BATCH_REQUEST = """#set($keys = [])
#foreach($s in $ctx.args.slots)
  $util.qr($keys.add({
    "owner": $util.dynamodb.toDynamoDB($ctx.args.owner),
    "slot": $util.dynamodb.toDynamoDB($s)
  }))
#end
{
  "version": "2018-05-29",
  "operation": "OPERATION",
  "tables": {
    "TABLE_NAME": { "keys": $util.toJson($keys), "consistentRead": true }
  }
}"""

BATCH_RESULT = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.data.get("TABLE_NAME"))"""

_ROLE_RETRIES = 10


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float, floor_s: float = 20.0) -> float:
    """Seconds a wait may take: ``cap_s`` under the check's remaining time, never below ``floor_s``."""
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))


def _make_table(ctx, ddb, name: str) -> str:
    """An on-demand table keyed by owner (hash) and slot (range); returns its ARN."""
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "owner", "KeyType": "HASH"},
                   {"AttributeName": "slot", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "owner", "AttributeType": "S"},
                              {"AttributeName": "slot", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": int(_budget(ctx, 120.0) / 2)})
    return ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _make_role(ctx, iam, name: str, table_arn: str) -> str:
    """A role AppSync assumes, allowed only BatchGetItem on the one table; returns its ARN."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:BatchGetItem"], "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="slot-batch-read", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="slot-batch-read"), "NoSuchEntity"))
    return arn


def _post(ctx, url: str, api_key: str, query: str, variables: dict) -> dict:
    """One GraphQL POST under the API key; the decoded body, or the HTTP status and raw text."""
    tls = _tls(ctx.http_verify)
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, "raw": exc.read().decode("utf-8", "replace")}


def _first_use(ctx, call) -> dict:
    """``call()`` retried while the new role is not yet usable by AppSync, at most ten tries."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    delay = 1.0
    for _ in range(_ROLE_RETRIES):
        out = call()
        errors = out.get("errors") or []
        pending = errors and (errors[0].get("errorType") == "Unauthorized"
                              or "AccessDeniedException" in (errors[0].get("message") or ""))
        if not pending or time.monotonic() > deadline:
            return out
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    return out


def _only_error(out: dict) -> tuple:
    """``(errorType, message)`` of the single GraphQL error."""
    errors = out.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {out!r}"
    return errors[0].get("errorType"), errors[0].get("message")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A BatchGetItem template's operation must read exactly BatchGetItem: the same template with
    batchGetItem is refused and returns no item, while the exact spelling returns both items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-batch-get-item.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-slots-")
    table_arn = _make_table(ctx, ddb, table)
    role_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-xsvc-slotbg-"), table_arn)

    owner = ctx.unique_name("own-")
    for slot in ("left", "right"):
        ddb.put_item(TableName=table,
                     Item={"owner": {"S": owner}, "slot": {"S": slot}, "note": {"S": f"n-{slot}"}})

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-slotbg-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    appsync.create_data_source(apiId=api_id, name="slots", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    result = BATCH_RESULT.replace("TABLE_NAME", table)
    for field, operation in (("slotsExact", "BatchGetItem"), ("slotsLowered", "batchGetItem")):
        request = BATCH_REQUEST.replace("OPERATION", operation).replace("TABLE_NAME", table)
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="slots", requestMappingTemplate=request,
                                responseMappingTemplate=result)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])

    args = {"o": owner, "s": ["left", "right"]}
    query = "query Q($o: String!, $s: [String!]!) { %s(owner: $o, slots: $s) { slot note } }"
    exact = _first_use(ctx, lambda: _post(ctx, url, api_key, query % "slotsExact", args))
    assert exact == {"data": {"slotsExact": [{"slot": "left", "note": "n-left"},
                                             {"slot": "right", "note": "n-right"}]}}, (
        f"the BatchGetItem spelling answered {exact!r}")

    lowered = _post(ctx, url, api_key, query % "slotsLowered", args)
    assert lowered.get("data") == {"slotsLowered": None}, (
        f"the batchGetItem spelling returned data {lowered!r}")
    got = _only_error(lowered)
    want = ("MappingTemplate", "Unsupported operation 'batchGetItem'.")
    assert got == want, f"the batchGetItem spelling was refused with {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
