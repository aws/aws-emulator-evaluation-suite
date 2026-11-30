"""js-delete-custom-condition-handler-reject-rejected-item-kept."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-delete-custom-condition-handler-reject-rejected-item-kept"
GROUP = "condition-check"
SERVICES = ["appsync", "lambda"]

# A failed delete condition is discarded only when the caller passed mode "lenient".
_DECIDER = '''
def handler(event, context):
    mode = (event.get("arguments") or {}).get("mode", "")
    return {"action": "discard"} if mode == "lenient" else {"action": "reject"}
'''

_SCHEMA = """
type Note { id: ID! body: String seq: Int }
type Query { note(id: ID!): Note }
type Mutation { erase(id: ID!, seq: Int!, mode: String!): Note }
schema { query: Query mutation: Mutation }
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_READ = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', consistentRead: true,
           key: util.dynamodb.toMapValues({ id: ctx.args.id }) };
}
export function response(ctx) { return ctx.result; }
"""

_ERASE = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'DeleteItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    condition: {
      expression: '#s = :s',
      expressionNames: { '#s': 'seq' },
      expressionValues: util.dynamodb.toMapValues({ ':s': ctx.args.seq }),
      conditionalCheckFailedHandler: { strategy: 'Custom', lambdaArn: 'DECIDER_ARN' },
    },
  };
}
export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type, ctx.result);
  }
  return ctx.result;
}
"""


def _gone(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _left(ctx) -> float:
    """Seconds the runner still allows; a generous default outside a runner's budget."""
    left = ctx.time_left()
    return 600.0 if left is None else left


def _clear_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _role(ctx, iam, service: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-jsdel-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, name), "NoSuchEntity"))
    return name, arn


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new execution role is not yet assumable."""
    deadline = time.monotonic() + max(20.0, min(90.0, _left(ctx) - 150))
    attempt = 0
    while True:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="main.handler",
                Role=role_arn, Code={"ZipFile": _package(_DECIDER)}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            attempt += 1
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or attempt >= 10 or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 8))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _gql(ctx, url: str, key: str, query: str):
    req = urllib.request.Request(
        ctx.endpoint_url(url), method="POST", data=json.dumps({"query": query}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, **json.loads(exc.read() or b"{}")}


def _note(ctx, url: str, key: str, nid: str):
    return _gql(ctx, url, key, f'query {{ note(id: "{nid}") {{ id body seq }} }}')


def _erase(ctx, url: str, key: str, nid: str, seq: int, mode: str):
    return _gql(ctx, url, key,
                f'mutation {{ erase(id: "{nid}", seq: {seq}, mode: "{mode}") {{ id body seq }} }}')


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JavaScript DeleteItem whose condition fails under the Custom strategy errors when the
    handler Lambda answers reject and keeps the item; at the matching seq the delete goes through.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-jsdel-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    _, exec_arn = _role(ctx, iam, "lambda.amazonaws.com")
    fn = ctx.unique_name("sim2real-xsvc-jsdel-")[:64]
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(ctx, lam, fn, exec_arn)
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn),
                         "ResourceNotFoundException"))

    ds_role, ds_arn = _role(ctx, iam, "appsync.amazonaws.com")
    iam.put_role_policy(RoleName=ds_role, PolicyName="notes-and-decider", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:DeleteItem"],
             "Resource": table_arn},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-jsdel-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    deadline = time.monotonic() + max(20.0, min(120.0, _left(ctx) - 150))
    state = appsync.get_schema_creation_status(apiId=api_id)
    while state["status"] not in ("SUCCESS", "ACTIVE", "FAILED") and time.monotonic() < deadline:
        time.sleep(2)
        state = appsync.get_schema_creation_status(apiId=api_id)
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema creation ended {state!r}"

    appsync.create_data_source(
        apiId=api_id, name="notes", type="AMAZON_DYNAMODB", serviceRoleArn=ds_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="note",
                            dataSourceName="notes", runtime=_RUNTIME, code=_READ)
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="erase",
                            dataSourceName="notes", runtime=_RUNTIME,
                            code=_ERASE.replace("DECIDER_ARN", fn_arn))

    nid = ctx.unique_name("note-")
    ddb.put_item(TableName=table, Item={"id": {"S": nid}, "body": {"S": "keep me"},
                                        "seq": {"N": "4"}})
    present = {"data": {"note": {"id": nid, "body": "keep me", "seq": 4}}}
    url = api["uris"]["GRAPHQL"]
    deadline = time.monotonic() + max(20.0, min(90.0, _left(ctx) - 120))
    streak, body = 0, None
    while streak < 3:
        # a new API, key and resolver reach every serving host only after a moment
        body = _note(ctx, url, key, nid)
        streak = streak + 1 if body == present else 0
        if streak < 3:
            assert time.monotonic() < deadline, f"the seeded note reads {body!r}"
            time.sleep(1)

    body = _erase(ctx, url, key, nid, 3, "strict")
    errors = body.get("errors") or []
    assert len(errors) == 1 and errors[0].get("errorType") == (
        "DynamoDB:ConditionalCheckFailedException"), f"a rejected stale erase answered {body!r}"
    # the message goes on to name the DynamoDB request id, which differs per request
    lead = errors[0].get("message", "").split(" (Service:")[0]
    assert lead == "The conditional request failed", (
        f"the rejection message was {errors[0].get('message')!r}"
    )
    assert (body.get("data") or {}).get("erase") is None, f"the rejected erase returned {body!r}"
    after = _note(ctx, url, key, nid)
    assert after == present, f"after the handler rejected, the note reads {after!r}"

    body = _erase(ctx, url, key, nid, 3, "lenient")
    assert body == {"data": {"erase": {"id": nid, "body": "keep me", "seq": 4}}}, (
        f"a stale erase the handler discards answered {body!r}"
    )
    after = _note(ctx, url, key, nid)
    assert after == present, f"after the handler discarded, the note reads {after!r}"

    body = _erase(ctx, url, key, nid, 4, "strict")
    assert body == {"data": {"erase": {"id": nid, "body": "keep me", "seq": 4}}}, (
        f"an erase at the current seq answered {body!r}"
    )
    gone = _note(ctx, url, key, nid)
    assert gone == {"data": {"note": None}}, f"the erased note still reads {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
