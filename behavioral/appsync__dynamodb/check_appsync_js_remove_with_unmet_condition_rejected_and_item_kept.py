"""appsync-js-remove-with-unmet-condition-rejected-and-item-kept."""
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

CHECK = "appsync-js-remove-with-unmet-condition-rejected-and-item-kept"
GROUP = "js-dynamodb-module"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { ping: String }
type Task { id: ID! owner: String title: String }
type Mutation { dropTask(id: ID!, owner: String!): Task }
schema { query: Query mutation: Mutation }
"""

RESOLVER = """import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  return ddb.remove({
    key: { id: ctx.args.id },
    condition: { owner: { eq: ctx.args.owner } },
  });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

DROP = "mutation Drop($id: ID!, $owner: String!) { dropTask(id: $id, owner: $owner) { id owner title } }"


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """remove() with a condition becomes a conditional DeleteItem: an owner mismatch is refused with
    the conditional-check error and the item stays, while the matching owner deletes it.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _own_table(ctx, ddb, ["id"])
    role_arn = _source_role(ctx, iam, table_arn, ["dynamodb:DeleteItem"])
    api_id, url = _iam_api(ctx, appsync, SDL)
    _js_resolver(ctx, appsync, api_id, table, role_arn, "Mutation.dropTask", RESOLVER)

    kept, control = ctx.unique_name("task-kept-"), ctx.unique_name("task-control-")
    for task_id, title in ((kept, "file report"), (control, "water plants")):
        ddb.put_item(
            TableName=table,
            Item={"id": {"S": task_id}, "owner": {"S": "Jane Doe"}, "title": {"S": title}},
        )

    def read(task_id: str) -> dict | None:
        return ddb.get_item(TableName=table, Key={"id": {"S": task_id}}, ConsistentRead=True).get("Item")

    ok = _first_use(ctx, url, DROP, {"id": control, "owner": "Jane Doe"})
    assert not ok.get("errors"), f"the matching-owner remove answered errors: {ok!r}"
    assert ok["data"]["dropTask"] == {"id": control, "owner": "Jane Doe", "title": "water plants"}, (
        f"the matching-owner remove returned {ok['data']!r}"
    )
    assert read(control) is None, "the matching-owner remove left its item in the table"

    refused = _graphql(ctx, url, DROP, {"id": kept, "owner": "John Doe"})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"the owner-mismatch remove was not refused once: {refused!r}"
    assert refused["data"] == {"dropTask": None}, f"the refused remove still returned data {refused['data']!r}"
    message = errors[0]["message"]
    got = (errors[0].get("errorType"), message.split(" (Service: ")[0])
    assert got == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"owner-mismatch remove answered {got!r}"
    )
    after = read(kept)
    assert after == {"id": {"S": kept}, "owner": {"S": "Jane Doe"}, "title": {"S": "file report"}}, (
        f"the refused remove changed the item to {after!r}"
    )

    again = _graphql(ctx, url, DROP, {"id": kept, "owner": "Jane Doe"})
    assert not again.get("errors"), f"the same remove with the matching owner answered errors: {again!r}"
    assert again["data"]["dropTask"]["id"] == kept, f"the matching-owner remove returned {again['data']!r}"
    assert read(kept) is None, "the matching-owner remove left the item in the table"



def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_table(ctx: Any, ddb: Any, key_names: list[str]) -> tuple[str, str]:
    """An on-demand table keyed on string ``key_names`` (hash, then optional range)."""
    name = ctx.unique_name("sim2real-xsvc-jsddb-")
    kinds = ["HASH", "RANGE"]
    resp = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in key_names],
        KeySchema=[{"AttributeName": k, "KeyType": kinds[i]} for i, k in enumerate(key_names)],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, resp["TableDescription"]["TableArn"]


def _source_role(ctx: Any, iam: Any, table_arn: str, actions: list[str]) -> str:
    """A role AppSync assumes, allowed exactly ``actions`` on the one table."""
    role = ctx.unique_name("sim2real-xsvc-jsddb-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": table_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="table-access", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="table-access"), "NoSuchEntity")
    )
    return arn


def _iam_api(ctx: Any, appsync: Any, sdl: str) -> tuple[str, str]:
    """A GraphQL API that admits only SigV4-signed callers, with ``sdl`` as its schema."""
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-jsddb-api-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=sdl.encode())
    deadline = time.monotonic() + 90
    state = {}
    while time.monotonic() < deadline:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return api_id, api["uris"]["GRAPHQL"]
        if state["status"] == "FAILED":
            raise AssertionError(f"schema was refused: {state.get('details')!r}")
        time.sleep(2)
    raise AssertionError(f"schema never became active; last status {state!r}")


def _js_resolver(ctx: Any, appsync: Any, api_id: str, table: str, role_arn: str, field: str, code: str) -> None:
    """A DynamoDB data source on ``table`` and an APPSYNC_JS unit resolver on Mutation/Query ``field``."""
    appsync.create_data_source(
        apiId=api_id,
        name="tablesource",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_data_source(apiId=api_id, name="tablesource"), "NotFoundException")
    )
    type_name, field_name = field.split(".")
    appsync.create_resolver(
        apiId=api_id,
        typeName=type_name,
        fieldName=field_name,
        dataSourceName="tablesource",
        kind="UNIT",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=code,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName=type_name, fieldName=field_name),
            "NotFoundException",
        )
    )


def _tls(verify: Any) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _graphql(ctx: Any, graphql_url: str, document: str, variables: dict[str, Any]) -> dict[str, Any]:
    """POST one SigV4-signed GraphQL document to the API's published endpoint."""
    url = ctx.endpoint_url(graphql_url)
    body = json.dumps({"query": document, "variables": variables})
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=body.encode(), method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, **json.loads(exc.read() or b"{}")}


def _first_use(ctx: Any, graphql_url: str, document: str, variables: dict[str, Any]) -> dict[str, Any]:
    """The first call, repeated only while the new data-source role is not yet assumable."""
    answer: dict[str, Any] = {}
    for attempt in range(8):
        answer = _graphql(ctx, graphql_url, document, variables)
        text = json.dumps(answer.get("errors") or [])
        if "not authorized to perform" not in text and "assume" not in text.lower():
            return answer
        time.sleep(min(2 * 2**attempt, 15))
    return answer


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
