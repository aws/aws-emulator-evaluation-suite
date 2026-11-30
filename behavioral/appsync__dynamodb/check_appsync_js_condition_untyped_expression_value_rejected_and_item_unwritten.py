"""appsync-js-condition-untyped-expression-value-rejected-and-item-unwritten."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-condition-untyped-expression-value-rejected-and-item-unwritten"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Query { noop: String }
type Mutation {
  putTyped(id: String!, note: String!): AWSJSON
  putUntyped(id: String!, note: String!): AWSJSON
}
"""

# The two resolvers differ only in how the condition's one expression value is written.
PUT = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const { id, note } = ctx.args;
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk: id }),
    attributeValues: util.dynamodb.toMapValues({ note }),
    condition: {
      expression: 'attribute_not_exists(pk) OR note <> :n',
      expressionValues: { ':n': @@VALUE@@ },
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

TYPED_Q = "mutation P($id: String!, $note: String!) { putTyped(id: $id, note: $note) }"
UNTYPED_Q = "mutation P($id: String!, $note: String!) { putUntyped(id: $id, note: $note) }"


def _undo(fn, *gone):
    """A cleanup that runs ``fn`` and treats only the named not-found codes as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _budget(ctx, cap_s):
    """A wait bound that never exceeds what the check has left, with a floor."""
    return max(10.0, min(cap_s, (ctx.time_left() or 300.0) - 60.0))


def _until(read, done, *, budget_s, label):
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s, last {value!r}")
        time.sleep(2.0)


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _post(url, headers, query, variables, verify):
    """Send one GraphQL request; return the decoded response body."""
    resp = requests.post(url, json={"query": query, "variables": variables}, headers=headers,
                         timeout=30, verify=verify)
    assert resp.status_code == 200, f"GraphQL POST answered HTTP {resp.status_code}: {resp.text!r}"
    return resp.json()


def _propagating(body):
    """True while AppSync cannot yet assume, or DynamoDB not yet honour, the new data source role."""
    for err in body.get("errors") or []:
        if err.get("errorType") == "Unauthorized" and (err.get("message") or "").startswith(
                "Unable to assume role"):
            return True
        if err.get("errorType") in ("DynamoDB:UnrecognizedClientException",
                                    "DynamoDB:AccessDeniedException"):
            return True
    return False


def _send(ctx, url, headers, query, variables):
    """POST, re-sending (at most 10 times) only while the new role is still propagating."""
    end = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        body = _post(url, headers, query, variables, ctx.http_verify)
        if not _propagating(body) or time.monotonic() > end:
            return body
        time.sleep(min(2.0 * 2 ** attempt, 10.0))
    return body


def _stored(ddb, table, pk):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _table(ctx, ddb, prefix, label):
    name = ctx.unique_name(prefix)
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda n=name: ddb.delete_table(TableName=n), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _graphql_api(ctx, label, prefix, actions, table, table_arn, resolvers):
    """A GraphQL API whose DynamoDB data source role allows ``actions`` on the one table, with
    one JS resolver per Mutation field; return its (url, headers)."""
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    role = ctx.unique_name(prefix + "role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="table-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name(prefix), authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _until(lambda: gql.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), budget_s=_budget(ctx, 120.0),
                    label="schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"
    gql.create_data_source(apiId=api_id, name="items", type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, code in resolvers.items():
        gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                            dataSourceName="items", code=code.replace("@@T@@", table),
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    return url, {"x-api-key": key, **route}


def _refused(body):
    """(errorType, message) of the single GraphQL error; an answer carrying none raises."""
    errors = body.get("errors") or []
    if not errors:
        raise AssertionError(f"expected the resolver to be refused, it answered {body!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A PutItem resolver whose condition passes an expression value without its DynamoDB type is
    refused and writes nothing, while the same condition with a typed value writes the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    ddb = ctx.client("dynamodb")
    label = [{"Key": "sim2real", "Value": CHECK}]
    table, table_arn = _table(ctx, ddb, "sim2real-xsvc-cvt-", label)
    url, headers = _graphql_api(ctx, label, "sim2real-xsvc-cvt-", "dynamodb:PutItem", table,
                                table_arn, {
                                    "putTyped": PUT.replace("@@VALUE@@", "{ S: note }"),
                                    "putUntyped": PUT.replace("@@VALUE@@", "note"),
                                })

    body = _send(ctx, url, headers, TYPED_Q, {"id": "warm", "note": "first"})
    assert not body.get("errors"), f"the typed condition was refused: {body!r}"
    assert _stored(ddb, table, "warm") == {"pk": {"S": "warm"}, "note": {"S": "first"}}, (
        f"the typed write stored {_stored(ddb, table, 'warm')!r}")

    body = _send(ctx, url, headers, UNTYPED_Q, {"id": "loose", "note": "second"})
    error_type, message = _refused(body)
    assert isinstance(error_type, str) and error_type, (
        f"the untyped expression value was refused without an errorType: {error_type!r}")
    want = ("Expected JSON object for attribute value "
            "'$[condition][expressionValues][:n]' but got 'STRING' instead.")
    assert message == want, (
        f"the untyped expression value was refused with {message!r}, expected {want!r}")
    assert body.get("data", {}).get("putUntyped") is None, (
        f"the refused write still returned data: {body.get('data')!r}")
    assert _stored(ddb, table, "loose") is None, (
        f"the refused write stored {_stored(ddb, table, 'loose')!r}")

    body = _send(ctx, url, headers, TYPED_Q, {"id": "loose", "note": "second"})
    assert not body.get("errors"), f"the typed retry was refused: {body!r}"
    assert json.loads(body["data"]["putTyped"]) == {"pk": "loose", "note": "second"}, (
        f"the typed retry returned {body['data']['putTyped']!r}")
    assert _stored(ddb, table, "loose") == {"pk": {"S": "loose"}, "note": {"S": "second"}}, (
        f"the typed retry stored {_stored(ddb, table, 'loose')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
