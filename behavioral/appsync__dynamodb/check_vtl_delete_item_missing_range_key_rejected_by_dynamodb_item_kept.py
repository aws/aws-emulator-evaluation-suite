"""vtl-delete-item-missing-range-key-rejected-by-dynamodb-item-kept."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-delete-item-missing-range-key-rejected-by-dynamodb-item-kept"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Slot { owner: String! slot: String! note: String }
type Query { unused: String }
type Mutation {
  clearSlot(owner: String!, slot: String!): Slot
  clearOwner(owner: String!): Slot
}
schema { query: Query mutation: Mutation }
"""

CLEAR_REQUEST = """{
  "version": "2018-05-29",
  "operation": "DeleteItem",
  "key": {
    "owner": $util.dynamodb.toDynamoDBJson($ctx.args.owner),
    "slot": $util.dynamodb.toDynamoDBJson($ctx.args.slot)
  }
}"""

OWNER_ONLY_REQUEST = """{
  "version": "2018-05-29",
  "operation": "DeleteItem",
  "key": {
    "owner": $util.dynamodb.toDynamoDBJson($ctx.args.owner)
  }
}"""

PASS_THROUGH = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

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
    """A role AppSync assumes, allowed only DeleteItem on the one table; returns its ARN."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:DeleteItem"], "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="slot-delete", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="slot-delete"), "NoSuchEntity"))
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


def _stored(ddb, table: str, owner: str, slot: str):
    """The item at (owner, slot) by a strongly consistent read, or None."""
    return ddb.get_item(TableName=table, ConsistentRead=True,
                        Key={"owner": {"S": owner}, "slot": {"S": slot}}).get("Item")


def _only_error(out: dict) -> tuple:
    """``(errorType, message)`` of the single GraphQL error, the message cut before the
    service, status and request-id detail AppSync appends to it."""
    errors = out.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {out!r}"
    message = (errors[0].get("message") or "").split(" (Service: ")[0]
    return errors[0].get("errorType"), message


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A DeleteItem template whose key omits the table's range key reaches DynamoDB, which refuses
    the key; the GraphQL error carries that refusal and no item under the owner is deleted.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-deleteitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-slots-")
    table_arn = _make_table(ctx, ddb, table)
    role_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-xsvc-slotdel-"), table_arn)

    owner = ctx.unique_name("own-")
    for slot in ("east", "west", "up"):
        ddb.put_item(TableName=table,
                     Item={"owner": {"S": owner}, "slot": {"S": slot}, "note": {"S": f"n-{slot}"}})

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-slots-"),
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
    for field, template in (("clearSlot", CLEAR_REQUEST), ("clearOwner", OWNER_ONLY_REQUEST)):
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                dataSourceName="slots", requestMappingTemplate=template,
                                responseMappingTemplate=PASS_THROUGH)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])

    # Positive control: the full key's legal neighbour deletes its one item.
    full = "mutation F($o: String!, $s: String!) { clearSlot(owner: $o, slot: $s) { slot note } }"
    out = _first_use(ctx, lambda: _post(ctx, url, api_key, full, {"o": owner, "s": "up"}))
    assert out == {"data": {"clearSlot": {"slot": "up", "note": "n-up"}}}, (
        f"the full-key delete answered {out!r}")
    assert _stored(ddb, table, owner, "up") is None, "the full-key delete left (owner, up) stored"

    partial = "mutation P($o: String!) { clearOwner(owner: $o) { slot note } }"
    refused = _post(ctx, url, api_key, partial, {"o": owner})
    assert refused.get("data") == {"clearOwner": None}, f"the hash-only delete answered {refused!r}"
    got = _only_error(refused)
    want = ("DynamoDB:DynamoDbException",
            "The provided key element does not match the schema")
    assert got == want, f"the hash-only delete was refused with {got!r}, expected {want!r}"

    for slot in ("east", "west"):
        item = _stored(ddb, table, owner, slot)
        assert item == {"owner": {"S": owner}, "slot": {"S": slot}, "note": {"S": f"n-{slot}"}}, (
            f"(owner, {slot}) reads {item!r} after the refused hash-only delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
