"""condition-failure-differing-put-goes-to-custom-handler-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "condition-failure-differing-put-goes-to-custom-handler-rejected"
GROUP = "conditional-writes"
SERVICES = ["appsync", "dynamodb", "lambda"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Card { id: ID! label: String }
type Query { card(id: ID!): Card }
type Mutation { claim(id: ID!, label: String!): Card }
"""

# Writes only a card that does not exist yet; any condition failure goes to the handler.
CLAIM_VTL = """{
  "version": "2017-02-28",
  "operation": "PutItem",
  "key": {"id": $util.dynamodb.toDynamoDBJson($ctx.args.id)},
  "attributeValues": {"label": $util.dynamodb.toDynamoDBJson($ctx.args.label)},
  "condition": {
    "expression": "attribute_not_exists(id)",
    "conditionalCheckFailedHandler": {"strategy": "Custom", "lambdaArn": "%s"}
  }
}"""

RESPONSE_VTL = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

# Discards a claim whose label asks to be kept quiet and rejects every other one.
HANDLER = """def handler(event, context):
    if event["arguments"]["label"].startswith("quiet-"):
        return {"action": "discard"}
    return {"action": "reject"}
"""

REFUSED_TYPE = "DynamoDB:ConditionalCheckFailedException"
# DynamoDB's sentence; AWS follows it with a parenthesised service detail carrying a request id.
REFUSED_SENTENCE = "The conditional request failed"


def _tags_list():
    return [{"Key": "sim2real", "Value": CHECK[:250]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what, cap_s=180.0):
    """Poll ``read`` until ``done`` holds, within the check's remaining time."""
    deadline = time.monotonic() + min(cap_s, max(10.0, (ctx.time_left() or cap_s) - 30.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last observation {last!r}")
        time.sleep(2.0)


def _role(ctx, service, statements):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-putc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_tags_list())["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="access", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name,
                                                                PolicyName="access"),
                                 "NoSuchEntity"))
    return arn


def _table(ctx):
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-xsvc-putc-")
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=_tags_list(),
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]

    def drop():
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20})

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    _wait_for(ctx, lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
              lambda s: s == "ACTIVE", "the table reaching ACTIVE")
    return name, arn


def _handler(ctx, role_arn):
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", HANDLER)
    name = ctx.unique_name("sim2real-xsvc-putc-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=f"/aws/lambda/{name}"),
                             "ResourceNotFoundException"))

    def create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": buf.getvalue()}, Timeout=10,
                Tags={"sim2real": CHECK[:250]})
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    made = _wait_for(ctx, create, lambda r: r is not None, "the handler creation", 90.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
              lambda s: s == "Active", "the handler reaching Active")
    return made["FunctionArn"]


def _post(url, verify, headers, body):
    """POST a GraphQL body; return (HTTP status, parsed JSON)."""
    resp = requests.post(url, json=body, headers=headers, verify=verify, timeout=40)
    return resp.status_code, (resp.json() if resp.content else {})


def _stored(ddb, table, item_id):
    item = ddb.get_item(TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True)
    found = item.get("Item")
    assert found is not None, f"the card is missing from DynamoDB: {item!r}"
    return found["label"]["S"]


def _refusal(body):
    """(type, leading sentence) of each GraphQL error."""
    return [(e.get("errorType"), (e.get("message") or "").split(" (", 1)[0])
            for e in (body.get("errors") or [])]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A failed PutItem condition whose stored item equals the write succeeds without the Custom
    handler; one whose item differs goes to the Lambda, whose reject refuses the write and whose
    discard returns the stored item, leaving DynamoDB unchanged either way.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    table, table_arn = _table(ctx)
    fn_arn = _handler(ctx, _role(ctx, "lambda.amazonaws.com", []))
    ds_role = _role(ctx, "appsync.amazonaws.com", [
        {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
         "Resource": table_arn},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-putc-api-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK[:250]})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                      lambda r: r["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="cards", type="AMAZON_DYNAMODB",
                               serviceRoleArn=ds_role,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="cards"),
                             "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="claim",
                            dataSourceName="cards", requestMappingTemplate=CLAIM_VTL % fn_arn,
                            responseMappingTemplate=RESPONSE_VTL)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="claim"),
        "NotFoundException"))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    card = ctx.unique_name("c")
    claim_q = "mutation C($id: ID!, $l: String!) { claim(id: $id, label: $l) { id label } }"

    def claim(label):
        return _post(url, ctx.http_verify, {"x-api-key": key},
                     {"query": claim_q, "variables": {"id": card, "l": label}})

    # Until the service role propagates, AppSync answers with an authorization error.
    status, first = _wait_for(ctx, lambda: claim("owner"),
                              lambda r: r[0] == 200 and not r[1].get("errors"),
                              "the first claim succeeding", 150.0)
    assert first == {"data": {"claim": {"id": card, "label": "owner"}}}, (
        f"the first claim answered {first!r}"
    )

    # The handler would reject this label, so success means the handler was not consulted.
    status, same = claim("owner")
    assert (status, same) == (200, {"data": {"claim": {"id": card, "label": "owner"}}}), (
        f"a repeat of the stored item must succeed without the handler; got HTTP {status!r}: "
        f"{same!r}"
    )

    status, refused = claim("intruder")
    want = [(REFUSED_TYPE, REFUSED_SENTENCE)]
    assert (status, _refusal(refused)) == (200, want), (
        f"the handler's reject must refuse a differing write; "
        f"got HTTP {status!r}: {refused!r}"
    )
    assert (refused.get("data") or {}).get("claim") is None, (
        f"a refused claim still returned a card: {refused!r}"
    )
    assert _stored(ddb, table, card) == "owner", (
        f"the rejected write reached DynamoDB: label is {_stored(ddb, table, card)!r}"
    )

    status, quiet = claim("quiet-intruder")
    assert (status, quiet) == (200, {"data": {"claim": {"id": card, "label": "owner"}}}), (
        f"the handler's discard must answer with the stored card; got HTTP {status!r}: {quiet!r}"
    )
    assert _stored(ddb, table, card) == "owner", (
        f"the discarded write reached DynamoDB: label is {_stored(ddb, table, card)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
