"""appsync-custom-conflict-retry-naming-another-key-or-operation-rejected."""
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

CHECK = "appsync-custom-conflict-retry-naming-another-key-or-operation-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
schema { query: Query mutation: Mutation }
type Parcel { parcelId: ID! stage: String note: String }
type Query { noop: String }
type Mutation { register(parcelId: ID!, stage: String!, redirect: String!, other: ID!): Parcel }
"""

# Puts only when the parcel is new; an existing one goes to the handler function.
_REGISTER = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ parcelId: ctx.args.parcelId }),
    attributeValues: util.dynamodb.toMapValues({ stage: ctx.args.stage }),
    condition: {
      expression: 'attribute_not_exists(parcelId)',
      conditionalCheckFailedHandler: { strategy: 'Custom', lambdaArn: '__HANDLER__' },
    },
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

# The handler always retries; `redirect` adds a different key or operation to the retry, which
# the guide says a retry cannot change.
_HANDLER = '''
def handler(event, context):
    args = event["arguments"]
    mapping = {
        "attributeValues": {"stage": {"S": "rerouted"}, "note": {"S": "from-handler"}},
        "condition": {"expression": "attribute_exists(parcelId)"},
    }
    if args["redirect"] == "key":
        mapping["key"] = {"parcelId": {"S": args["other"]}}
    elif args["redirect"] == "operation":
        mapping["operation"] = "DeleteItem"
    return {"action": "retry", "retryMapping": mapping}
'''

_MUTATION = (
    "mutation R($parcelId: ID!, $stage: String!, $redirect: String!, $other: ID!) "
    "{ register(parcelId: $parcelId, stage: $stage, redirect: $redirect, other: $other) "
    "{ parcelId stage note } }"
)


# AppSync suffixes DynamoDB's message with the service, status and a per-call request id, and
# notes that handling the failure raised again.
_SUFFIX = " (Service: DynamoDb, Status Code: 400, Request ID: "
_TRAILER = " An additional exception was encountered handling this exception."


def _undo(fn, *gone_codes):
    """A cleanup that deletes with ``fn`` and treats only ``gone_codes`` as already deleted."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _poll(ctx, read, ok, label, cap_s=150.0):
    """Repeat ``read()`` until ``ok`` accepts it, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    stop = time.monotonic() + budget
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {budget:.0f}s, last saw {got!r}")
        time.sleep(2)


def _reap_log_group(logs, name, budget_s=60.0):
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(2)


def _ssl_context(ctx):
    verify = ctx.http_verify
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    tls = ssl.create_default_context()
    if verify is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    return tls


def _post(ctx, url, key, variables):
    payload = json.dumps({"query": _MUTATION, "variables": variables}).encode()
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"content-type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=40, context=_ssl_context(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _role_not_ready(reply):
    """AppSync reports these while the data source role it was just given is not assumable yet."""
    for err in reply[1].get("errors") or []:
        text = str(err.get("message", ""))
        if text.startswith("Unable to assume role") or "security token included" in text:
            return True
    return False


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("handler.py", source)
    return buf.getvalue()


def _trust(service):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Custom condition-failure handler may retry only the same operation on the same item: a
    retryMapping naming another key or operation fails the mutation and changes no item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-parcels-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "parcelId", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "parcelId", "KeyType": "HASH"}], Tags=label,
    )
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    table_arn = _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                      lambda t: t["TableStatus"] == "ACTIVE", "table ACTIVE")["TableArn"]

    plain, mine, neighbour = ("r-" + table[-8:], "p-" + table[-8:], "q-" + table[-8:])
    for pid, stage in ((plain, "held"), (mine, "sorted"), (neighbour, "loaded")):
        ddb.put_item(TableName=table, Item={"parcelId": {"S": pid}, "stage": {"S": stage}})

    # The handler needs no permissions of its own; with none it writes no logs either.
    fn_role = ctx.unique_name("sim2real-xsvc-retryfn-")
    fn_role_arn = iam.create_role(RoleName=fn_role, Tags=label,
                                  AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"))
    fn_role_arn = fn_role_arn["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-retryfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=fn_role_arn,
                Handler="handler.handler", Code={"ZipFile": _zip(_HANDLER)}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago is refused until IAM propagates it.
            left = ctx.time_left()
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or attempt == 9 or (left is not None and left < 60)):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn),
                         "ResourceNotFoundException"))
    _poll(ctx, lambda: lam.get_function(FunctionName=fn)["Configuration"]["State"],
          lambda s: s in ("Active", "Failed"), "the function becoming Active")

    ds_role = ctx.unique_name("sim2real-xsvc-retryds-")
    iam.create_role(RoleName=ds_role, Tags=label,
                    AssumeRolePolicyDocument=_trust("appsync.amazonaws.com"))
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=ds_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=ds_role, PolicyName="parcels", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem",
                                           "dynamodb:DeleteItem"], "Resource": table_arn},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=ds_role, PolicyName="parcels"),
                         "NoSuchEntity"))
    ds_role_arn = iam.get_role(RoleName=ds_role)["Role"]["Arn"]

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-retry-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api = api["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    schema = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert schema["status"] == "SUCCESS", f"schema creation ended as {schema!r}"
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    appsync.create_data_source(apiId=api_id, name="parcels", type="AMAZON_DYNAMODB",
                               serviceRoleArn=ds_role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="register",
                            dataSourceName="parcels", code=_REGISTER.replace("__HANDLER__", fn_arn),
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def register(pid, redirect):
        variables = {"parcelId": pid, "stage": "intake", "redirect": redirect, "other": neighbour}
        return _poll(ctx, lambda: _post(ctx, url, key, variables),
                     lambda r: not _role_not_ready(r), "the data source role usable")

    def row(pid):
        item = ddb.get_item(TableName=table, Key={"parcelId": {"S": pid}},
                            ConsistentRead=True).get("Item")
        return None if item is None else {k: v["S"] for k, v in item.items()}

    # Control: an existing parcel fails the condition, and a plain retry writes the handler's values.
    status, body = register(plain, "none")
    assert status == 200 and not body.get("errors"), f"the plain retry failed: {status} {body!r}"
    handled = {"stage": "rerouted", "note": "from-handler"}
    assert body["data"]["register"] == {"parcelId": plain, **handled}, f"plain retry gave {body!r}"
    assert row(plain) == {"parcelId": plain, **handled}, f"the plain retry stored {row(plain)!r}"

    for redirect in ("key", "operation"):
        status, body = register(mine, redirect)
        assert status == 200, f"the {redirect} retry answered HTTP {status}: {body!r}"
        errors = body.get("errors") or []
        assert len(errors) == 1, f"the {redirect} retry gave {body!r}, expected one field error"
        head, sep, rest = str(errors[0].get("message")).partition(_SUFFIX)
        got = (body.get("data"), errors[0].get("errorType"), head, bool(sep),
               rest.endswith(_TRAILER), errors[0].get("path"))
        assert got == ({"register": None}, "DynamoDB:ConditionalCheckFailedException",
                       "The conditional request failed", True, True, ["register"]), (
            f"the retry naming another {redirect} was answered {errors[0]!r}"
        )
        assert row(mine) == {"parcelId": mine, "stage": "sorted"}, (
            f"the refused {redirect} retry changed the item to {row(mine)!r}"
        )
        assert row(neighbour) == {"parcelId": neighbour, "stage": "loaded"}, (
            f"the refused {redirect} retry changed the other item to {row(neighbour)!r}"
        )

    # The same mutation on the same item, with a retry that changes neither, goes through.
    status, body = register(mine, "none")
    assert status == 200 and not body.get("errors"), f"the plain retry failed: {status} {body!r}"
    assert row(mine) == {"parcelId": mine, **handled}, f"the plain retry stored {row(mine)!r}"
    assert row(neighbour) == {"parcelId": neighbour, "stage": "loaded"}, (
        f"the plain retry changed the other item to {row(neighbour)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
