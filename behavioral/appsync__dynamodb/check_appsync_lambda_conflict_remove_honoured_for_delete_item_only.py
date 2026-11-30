"""appsync-lambda-conflict-remove-honoured-for-delete-item-only."""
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

CHECK = "appsync-lambda-conflict-remove-honoured-for-delete-item-only"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_SCHEMA = """
type Card { id: ID! note: String _version: Int _deleted: Boolean }
type Query { card(id: ID!): Card }
type Mutation {
  addCard(id: ID!, note: String!): Card
  editCard(id: ID!, note: String!, v: Int!): Card
  dropCard(id: ID!, v: Int!): Card
}
schema { query: Query mutation: Mutation }
"""

_RESPONSE = """
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_ADD = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'PutItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }),
           attributeValues: util.dynamodb.toMapValues({ note: ctx.args.note }), _version: 1 };
}
""" + _RESPONSE

_EDIT = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'UpdateItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }),
           update: { expression: 'SET #n = :n', expressionNames: { '#n': 'note' },
                     expressionValues: util.dynamodb.toMapValues({ ':n': ctx.args.note }) },
           _version: ctx.args.v };
}
""" + _RESPONSE

_DROP = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'DeleteItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }),
           _version: ctx.args.v };
}
""" + _RESPONSE

# The conflict handler answers REMOVE to every conflict it is handed.
_HANDLER = 'def handler(event, context):\n    return {"action": "REMOVE"}\n'

_ADD_DOC = "mutation A($i: ID!, $n: String!) { addCard(id: $i, note: $n) { id note _version } }"
_EDIT_DOC = ("mutation E($i: ID!, $n: String!, $v: Int!) "
             "{ editCard(id: $i, note: $n, v: $v) { id note _version } }")
_DROP_DOC = ("mutation D($i: ID!, $v: Int!) "
             "{ dropCard(id: $i, v: $v) { id note _version _deleted } }")


def _gone(fn, *missing: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's not-found codes."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _new_role(ctx, iam, name: str, service: str) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, name), "NoSuchEntity"))
    return arn


def _new_table(ctx, ddb, name: str, keys: list) -> str:
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": k, "KeyType": kind} for k, kind in keys],
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k, _ in keys],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    return arn


def _reap_log_group(logs, name: str, budget_s: float) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while True:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
            if clean >= 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
        time.sleep(2)


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _graphql(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    """POST one GraphQL document to the API's published endpoint and decode the reply."""
    target, headers = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target, method="POST",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key, **headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            code, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        code, text = exc.code, exc.read().decode()
    assert code == 200, f"GraphQL POST answered HTTP {code}: {text[:400]!r}"
    return json.loads(text)


def _propagating(error: dict) -> bool:
    """An answer meaning the data source role or its policy is not yet usable."""
    return error.get("errorType") == "Unauthorized" or (
        "is not authorized to perform" in (error.get("message") or ""))


def _once_role_works(ctx, url, key, query, variables) -> dict:
    """Repeat a call while AppSync cannot yet assume the new data source role."""
    for attempt in range(8):
        body = _graphql(ctx, url, key, query, variables)
        errs = body.get("errors") or []
        if not errs or not _propagating(errs[0]):
            return body
        time.sleep(min(2 ** attempt, 8, max(1.0, (ctx.time_left() or 300.0) - 30)))
    raise AssertionError(f"the data source role was never assumable: {body!r}")


def _stored(ddb, table: str, ident: str) -> dict:
    return ddb.get_item(TableName=table, Key={"id": {"S": ident}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda conflict handler's REMOVE answer removes the item on a stale DeleteItem, but is
    supported only for DeleteItem: on a stale UpdateItem it is refused and the item is kept.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/conflict-detection-and-resolution.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-xsvc-cards-")
    delta = ctx.unique_name("sim2real-xsvc-cards-delta-")
    fn = ctx.unique_name("sim2real-xsvc-cards-handler-")

    fn_role_arn = _new_role(ctx, iam, ctx.unique_name("sim2real-xsvc-cards-fn-"),
                            "lambda.amazonaws.com")
    ds_role = ctx.unique_name("sim2real-xsvc-cards-ds-")
    ds_role_arn = _new_role(ctx, iam, ds_role, "appsync.amazonaws.com")
    # Granted before the function exists, so the grant has propagated by its first conflict.
    partition = ds_role_arn.split(":")[1]
    handler_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    iam.put_role_policy(RoleName=ds_role, PolicyName="cards-handler", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["lambda:InvokeFunction"], "Resource": handler_arn}]}))
    base_arn = _new_table(ctx, ddb, base, [("id", "HASH")])
    delta_arn = _new_table(ctx, ddb, delta, [("ds_pk", "HASH"), ("ds_sk", "RANGE")])
    iam.put_role_policy(RoleName=ds_role, PolicyName="cards-tables", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                       "dynamodb:DeleteItem"],
            "Resource": [base_arn, delta_arn]}]}))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("handler.py", _HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}",
                                           max(20.0, min(90.0, (ctx.time_left() or 300.0) - 10))))
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=fn_role_arn,
                Handler="handler.handler", Code={"ZipFile": archive.getvalue()},
                Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(min(2 ** attempt, 8, max(1.0, (ctx.time_left() or 300.0) - 60)))
    assert fn_arn == handler_arn, f"the handler ARN is {fn_arn!r}, not the granted {handler_arn!r}"
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    for name in (base, delta):
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-cards-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300.0) - 60))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"the schema did not build: {status!r}"

    appsync.create_data_source(
        apiId=api_id, name="cards", type="AMAZON_DYNAMODB", serviceRoleArn=ds_role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region, "versioned": True,
                        "deltaSyncConfig": {"baseTableTTL": 43200, "deltaSyncTableName": delta,
                                            "deltaSyncTableTTL": 60}},
    )
    sync = {"conflictHandler": "LAMBDA", "conflictDetection": "VERSION",
            "lambdaConflictHandlerConfig": {"lambdaConflictHandlerArn": fn_arn}}
    for field, code in (("addCard", _ADD), ("editCard", _EDIT), ("dropCard", _DROP)):
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                dataSourceName="cards", runtime=_JS, code=code, syncConfig=sync)
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["uris"]["GRAPHQL"]

    # Two cards, each moved to version 2 by a current-version edit, which raises no conflict.
    for ident in ("card-del", "card-upd"):
        made = _once_role_works(ctx, url, key, _ADD_DOC, {"i": ident, "n": "first"})
        assert made == {"data": {"addCard": {"id": ident, "note": "first", "_version": 1}}}, (
            f"a versioned create should stamp _version 1: {made!r}"
        )
        moved = _graphql(ctx, url, key, _EDIT_DOC, {"i": ident, "n": "second", "v": 1})
        assert moved == {"data": {"editCard": {"id": ident, "note": "second", "_version": 2}}}, (
            f"a current-version edit should advance to _version 2: {moved!r}"
        )

    # Positive control: a stale DeleteItem conflicts, and the handler's REMOVE deletes the item.
    removed = _once_role_works(ctx, url, key, _DROP_DOC, {"i": "card-del", "v": 1})
    assert removed == {"data": {"dropCard": {
            "id": "card-del", "note": "second", "_version": 3, "_deleted": True}}}, (
        f"REMOVE on a stale delete gave: {removed!r}"
    )
    # A versioned data source keeps a removed item as a tombstone at the next version.
    tomb = _stored(ddb, base, "card-del") or {}
    marks = {k: tomb.get(k) for k in ("note", "_version", "_deleted")}
    assert marks == {"note": {"S": "second"}, "_version": {"N": "3"}, "_deleted": {"BOOL": True}}, (
        f"the removed card should be a version 3 tombstone: {tomb!r}"
    )

    # The one broken thing: the same REMOVE answer to a stale UpdateItem.
    refused = _once_role_works(ctx, url, key, _EDIT_DOC, {"i": "card-upd", "n": "third", "v": 1})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error: {refused!r}"
    assert refused.get("data") == {"editCard": None}, f"the refused edit carried data: {refused!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("ConflictError", "Conflict handler returned a malformed response."), (
        f"REMOVE on a stale update gave {got!r}"
    )
    kept = _stored(ddb, base, "card-upd")
    assert kept is not None and kept.get("note") == {"S": "second"} and \
        kept.get("_version") == {"N": "2"} and "_deleted" not in kept, (
            f"the card behind the refused REMOVE should be unchanged at version 2: {kept!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
