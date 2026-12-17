"""appsync-js-delete-item-request-without-key-rejected-item-kept."""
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

CHECK = "appsync-js-delete-item-request-without-key-rejected-item-kept"
GROUP = "js-dynamodb-delete"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { status: String }
type Mutation {
  evict(ticket: String!): String
  evictUnkeyed(ticket: String!): String
}
schema { query: Query mutation: Mutation }
"""

KEYED = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { operation: 'DeleteItem', key: util.dynamodb.toMapValues({ ticket: ctx.args.ticket }) };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result ? ctx.result.note : null;
}
"""

# The same DeleteItem request with its required key left out.
UNKEYED = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { operation: 'DeleteItem' };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result ? ctx.result.note : null;
}
"""

NO_KEY = "DeleteItem requires a key to be provided."


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """A JS DeleteItem request object needs its key: without one the mutation is refused and the
    item stays, while the same request carrying the key deletes it and returns the old item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-deleteitem.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _ticket_table(ctx, ddb)
    role_arn = _delete_role(ctx, iam, table_arn)
    api_id, endpoint = _graphql_api(ctx, appsync)
    _data_source(ctx, appsync, api_id, table, role_arn)
    _js_field(ctx, appsync, api_id, "evict", KEYED)
    _js_field(ctx, appsync, api_id, "evictUnkeyed", UNKEYED)

    ticket = ctx.unique_name("ticket-")
    note = f"note for {ticket}"
    ddb.put_item(TableName=table, Item={"ticket": {"S": ticket}, "note": {"S": note}})

    def stored() -> dict[str, Any]:
        return ddb.get_item(TableName=table, Key={"ticket": {"S": ticket}}, ConsistentRead=True).get("Item", {})

    doc = "mutation E($t: String!) { evictUnkeyed(ticket: $t) }"
    refused = _until_role_usable(ctx, endpoint, doc, {"t": ticket})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"a DeleteItem request without a key was not refused once: {refused!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("Code", NO_KEY), f"a DeleteItem request without a key answered {got!r}"
    assert (refused.get("data") or {}).get("evictUnkeyed") is None, (
        f"the refused delete still answered data {refused.get('data')!r}")
    assert stored().get("note") == {"S": note}, f"the refused delete changed the item: {stored()!r}"

    done = _until_role_usable(ctx, endpoint, "mutation E($t: String!) { evict(ticket: $t) }", {"t": ticket})
    assert not done.get("errors"), f"the keyed DeleteItem answered errors: {done!r}"
    assert done["data"]["evict"] == note, f"the keyed DeleteItem returned {done['data']!r}"
    assert stored() == {}, f"the keyed DeleteItem left the item {stored()!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ticket_table(ctx: Any, ddb: Any) -> tuple[str, str]:
    """An on-demand table keyed by the string ``ticket``."""
    name = ctx.unique_name("sim2real-xsvc-delkey-")
    desc = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "ticket", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ticket", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, desc["TableArn"]


def _delete_role(ctx: Any, iam: Any, table_arn: str) -> str:
    """The data-source role: AppSync may assume it, and it may only DeleteItem on the table."""
    name = ctx.unique_name("sim2real-xsvc-delkey-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:DeleteItem"], "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="evict", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="evict"),
                             "NoSuchEntity"))
    return arn


def _graphql_api(ctx: Any, appsync: Any) -> tuple[str, str]:
    """An AWS_IAM GraphQL API with SDL loaded and its schema build finished."""
    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-delkey-api-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    seen: dict[str, Any] = {}
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        seen = appsync.get_schema_creation_status(apiId=api_id)
        if seen["status"] in ("SUCCESS", "ACTIVE"):
            return api_id, api["uris"]["GRAPHQL"]
        assert seen["status"] != "FAILED", f"schema build failed: {seen.get('details')!r}"
        time.sleep(2)
    raise AssertionError(f"schema build did not finish: {seen!r}")


def _data_source(ctx: Any, appsync: Any, api_id: str, table: str, role_arn: str) -> None:
    """The DynamoDB data source both resolvers share."""
    appsync.create_data_source(apiId=api_id, name="tickets", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="tickets"),
                             "NotFoundException"))


def _js_field(ctx: Any, appsync: Any, api_id: str, field: str, code: str) -> None:
    """An APPSYNC_JS unit resolver for Mutation.``field`` on the tickets data source."""
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                            dataSourceName="tickets", kind="UNIT",
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=code)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName=field),
        "NotFoundException"))


def _signed_post(ctx: Any, endpoint: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """POST one SigV4-signed GraphQL document to the published endpoint and parse the JSON."""
    url = ctx.endpoint_url(endpoint)
    body = json.dumps({"query": query, "variables": variables})
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    req = urllib.request.Request(url, data=body.encode(), method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, **json.loads(exc.read() or b"{}")}


def _until_role_usable(ctx: Any, endpoint: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """The first request, sent again while the new role is not yet assumable or authorized."""
    answer: dict[str, Any] = {}
    for attempt in range(8):
        answer = _signed_post(ctx, endpoint, query, variables)
        kinds = {e.get("errorType") for e in answer.get("errors") or []}
        if not kinds & {"Unauthorized", "DynamoDB:AccessDeniedException"}:
            return answer
        time.sleep(min(2 * 2 ** attempt, 15))
    return answer


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
