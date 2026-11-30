"""lambda-conflict-resolve-replaces-put-item-and-is-refused-for-delete-item."""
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

CHECK = "lambda-conflict-resolve-replaces-put-item-and-is-refused-for-delete-item"
GROUP = "conflict-resolution"
SERVICES = ["appsync", "dynamodb", "lambda"]

SCHEMA = """
type Doc { pk: ID! label: String extra: String _version: Int _deleted: Boolean }
type Query { unused: Doc }
type Mutation {
  putDoc(pk: ID!, label: String!, extra: String, version: Int!): Doc
  relabelDoc(pk: ID!, label: String!, version: Int!): Doc
  dropDoc(pk: ID!, version: Int!): Doc
}
schema { query: Query mutation: Mutation }
"""

PUT_DOC = """{
  "version": "2018-05-29",
  "operation": "PutItem",
  "key": {"pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk)},
  "attributeValues": {
    "label": $util.dynamodb.toDynamoDBJson($ctx.args.label),
    "extra": $util.dynamodb.toDynamoDBJson($ctx.args.extra)
  },
  "_version": $util.toJson($ctx.args.version)
}"""

RELABEL_DOC = """{
  "version": "2018-05-29",
  "operation": "UpdateItem",
  "key": {"pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk)},
  "update": {
    "expression": "SET #l = :l",
    "expressionNames": {"#l": "label"},
    "expressionValues": {":l": $util.dynamodb.toDynamoDBJson($ctx.args.label)}
  },
  "_version": $util.toJson($ctx.args.version)
}"""

DROP_DOC = """{
  "version": "2018-05-29",
  "operation": "DeleteItem",
  "key": {"pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk)},
  "_version": $util.toJson($ctx.args.version)
}"""

PASS_THROUGH = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type, $ctx.result)
#end
$util.toJson($ctx.result)"""

# The conflict handler: a put conflict is resolved with an item of the handler's own making (a
# different key, no `extra`); a delete conflict on an item it labelled answers RESOLVE as well,
# and any other delete conflict answers REMOVE.
HANDLER = '''
def handler(event, context):
    field = event["resolver"]["field"]
    existing = event.get("existingItem") or {}
    incoming = event.get("newItem") or {}
    if field != "dropDoc":
        return {"action": "RESOLVE", "item": {
            "pk": str(incoming.get("pk")) + "-moved",
            "label": "resolved-" + str(incoming.get("label")),
        }}
    if str(existing.get("label", "")).startswith("resolved-"):
        return {"action": "RESOLVE", "item": dict(existing)}
    return {"action": "REMOVE"}
'''

PUT = ("mutation P($pk: ID!, $label: String!, $extra: String, $v: Int!) "
       "{ putDoc(pk: $pk, label: $label, extra: $extra, version: $v) { pk label extra _version } }")
RELABEL = ("mutation R($pk: ID!, $label: String!, $v: Int!) "
           "{ relabelDoc(pk: $pk, label: $label, version: $v) { pk label extra _version } }")
DROP = "mutation D($pk: ID!, $v: Int!) { dropDoc(pk: $pk, version: $v) { pk label _version } }"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, what, read, done, floor_s=20.0):
    """Poll ``read`` until ``done`` holds, inside the check's remaining time."""
    left = ctx.time_left()
    budget = max(floor_s, (left - 30.0) if left is not None else 120.0)
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last {value!r}")
        time.sleep(2.0)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url, api_key, query, variables):
    target, extra = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target,
        data=json.dumps({"query": query, "variables": variables}).encode(),
        method="POST",
        headers={"content-type": "application/json", "x-api-key": api_key, **extra},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _role_not_ready(reply):
    """AppSync answers this way while its freshly created service role is still propagating."""
    status, body = reply
    errs = body.get("errors") or []
    if status != 200 or len(errs) != 1:
        return False
    text = (errs[0].get("message") or "").lower()
    return "assume role" in text or "security token" in text or "not authorized" in text


def _graphql(ctx, url, api_key, query, variables):
    """One GraphQL request, re-sent (at most 10 times) only while the service role propagates."""
    for attempt in range(10):
        reply = _post(ctx, url, api_key, query, variables)
        left = ctx.time_left()
        if not _role_not_ready(reply) or (left is not None and left < 40):
            return reply
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    return reply


def _stored(ddb, table, pk):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _plain(item):
    """A DynamoDB item as {name: scalar}, for comparison with what the handler wrote."""
    return {k: (v.get("S") if "S" in v else v.get("N") if "N" in v else v.get("BOOL"))
            for k, v in (item or {}).items()}


def _table(ctx, ddb, prefix, keys, tag_list):
    """An on-demand table with string keys ``[(name, HASH|RANGE)]``; returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in keys],
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k, _ in keys],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag_list,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name),
                             "ResourceNotFoundException"))
    return name, arn


def _role(ctx, iam, prefix, service, statements, tag_list):
    """A role ``service`` assumes; ``statements`` (possibly none) become its inline policy."""
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=tag_list)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=role, PolicyName="access", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="access"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role_arn, tags_map):
    """The conflict handler; its role grants nothing, so it writes no logs anywhere."""
    name = ctx.unique_name("sim2real-xsvc-conflict-")
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=f"/aws/lambda/{name}"),
        "ResourceNotFoundException"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("handler.py", HANDLER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="handler.handler", Code={"ZipFile": buf.getvalue()},
                Timeout=10, MemorySize=128, Tags=tags_map,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created execution role is refused until IAM propagates it.
            left = ctx.time_left()
            out_of_time = left is not None and left < 60
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or attempt == 9 or out_of_time):
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    state = _wait(ctx, "function Active",
                  lambda: lam.get_function_configuration(FunctionName=name)["State"],
                  lambda s: s in ("Active", "Failed"))
    assert state == "Active", f"the conflict handler did not become Active: {state!r}"
    return arn


def _ok(reply, field):
    status, body = reply
    assert status == 200 and not body.get("errors"), (
        f"{field} was expected to succeed; got {status!r}: {body!r}"
    )
    return body["data"][field]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A Lambda handler's RESOLVE on a stale PutItem replaces the stored item with its own, keeping
    the key; RESOLVE on a stale DeleteItem is refused and keeps the item, while REMOVE deletes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/conflict-detection-and-resolution.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    appsync = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    fn_role = _role(ctx, iam, "sim2real-xsvc-conflict-fn-", "lambda.amazonaws.com", [], tag_list)
    fn_arn = _function(ctx, lam, logs, fn_role, {"sim2real": CHECK})
    base, base_arn = _table(ctx, ddb, "sim2real-xsvc-conflict-", [("pk", "HASH")], tag_list)
    delta, delta_arn = _table(ctx, ddb, "sim2real-xsvc-conflict-delta-",
                              [("ds_pk", "HASH"), ("ds_sk", "RANGE")], tag_list)
    ds_role = _role(ctx, iam, "sim2real-xsvc-conflict-ds-", "appsync.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                    "dynamodb:DeleteItem"],
         "Resource": [base_arn, delta_arn]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
    ], tag_list)

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-conflict-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    url = api["uris"]["GRAPHQL"]
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    schema = _wait(ctx, "schema creation",
                   lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"))
    assert schema == "SUCCESS", f"the schema did not build: {schema!r}"
    for name in (base, delta):
        _wait(ctx, f"table {name} ACTIVE",
              lambda n=name: ddb.describe_table(TableName=n)["Table"]["TableStatus"],
              lambda s: s == "ACTIVE")
    appsync.create_data_source(
        apiId=api_id, name="docs", type="AMAZON_DYNAMODB", serviceRoleArn=ds_role,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region, "versioned": True,
                        "deltaSyncConfig": {"baseTableTTL": 60, "deltaSyncTableName": delta,
                                            "deltaSyncTableTTL": 60}})
    sync = {"conflictDetection": "VERSION", "conflictHandler": "LAMBDA",
            "lambdaConflictHandlerConfig": {"lambdaConflictHandlerArn": fn_arn}}
    for field, template in (("putDoc", PUT_DOC), ("relabelDoc", RELABEL_DOC),
                            ("dropDoc", DROP_DOC)):
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                dataSourceName="docs", requestMappingTemplate=template,
                                responseMappingTemplate=PASS_THROUGH, syncConfig=sync)

    pk = ctx.unique_name("doc-")
    _ok(_graphql(ctx, url, key, PUT, {"pk": pk, "label": "one", "extra": "kept", "v": 1}),
        "putDoc")
    current = _ok(_graphql(ctx, url, key, RELABEL, {"pk": pk, "label": "two", "v": 1}),
                  "relabelDoc")
    assert current == {"pk": pk, "label": "two", "extra": "kept", "_version": 2}, (
        f"a current-version update must apply without a conflict: {current!r}"
    )

    resolved = _ok(_graphql(ctx, url, key, PUT,
                            {"pk": pk, "label": "stale", "extra": "client", "v": 1}), "putDoc")
    assert resolved == {"pk": pk, "label": "resolved-stale", "extra": None, "_version": 3}, (
        f"RESOLVE must store the handler's item under the mutation's key: {resolved!r}"
    )
    stored = _plain(_stored(ddb, base, pk))
    assert {k: stored.get(k) for k in ("pk", "label", "extra", "_version")} == {
        "pk": pk, "label": "resolved-stale", "extra": None, "_version": "3"}, (
        f"DynamoDB does not hold the handler's replacement item: {stored!r}"
    )
    assert _stored(ddb, base, pk + "-moved") is None, (
        "the key in the handler's item must be ignored, yet an item exists under it"
    )

    status, body = _graphql(ctx, url, key, DROP, {"pk": pk, "v": 1})
    assert status == 200, f"a refused delete still answers HTTP 200; got {status!r}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for RESOLVE on a delete: {body!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("ConflictError", "Conflict handler returned a malformed response."), (
        f"RESOLVE is not an answer to a delete conflict; got {got!r}"
    )
    kept = _plain(_stored(ddb, base, pk))
    assert kept == stored, f"the refused delete changed the item: {stored!r} -> {kept!r}"

    other = ctx.unique_name("doc-")
    _ok(_graphql(ctx, url, key, PUT, {"pk": other, "label": "plain", "extra": "x", "v": 1}),
        "putDoc")
    _ok(_graphql(ctx, url, key, RELABEL, {"pk": other, "label": "plainer", "v": 1}),
        "relabelDoc")
    removed = _ok(_graphql(ctx, url, key, DROP, {"pk": other, "v": 1}), "dropDoc")
    assert removed is not None and removed.get("pk") == other, (
        f"REMOVE on a delete conflict must delete and return the item: {removed!r}"
    )
    gone = _plain(_stored(ddb, base, other))
    assert gone.get("_deleted") is True, (
        f"a versioned delete must leave the item marked _deleted: {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
