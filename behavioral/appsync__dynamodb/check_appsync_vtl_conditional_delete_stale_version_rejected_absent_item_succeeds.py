"""appsync-vtl-conditional-delete-stale-version-rejected-absent-item-succeeds."""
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

CHECK = "appsync-vtl-conditional-delete-stale-version-rejected-absent-item-succeeds"
GROUP = "vtl-condition-expressions"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Doc { slug: ID! rev: Int body: String }
type Query { noop: String }
type Mutation { retire(slug: ID!, rev: Int!): Doc }
schema { query: Query mutation: Mutation }
"""

REQUEST = """{
  "version": "2018-05-29",
  "operation": "DeleteItem",
  "key": { "slug": $util.dynamodb.toDynamoDBJson($ctx.args.slug) },
  "condition": {
    "expression": "#r = :rev",
    "expressionNames": { "#r": "rev" },
    "expressionValues": { ":rev": $util.dynamodb.toDynamoDBJson($ctx.args.rev) }
  }
}
"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)
"""

RETIRE = "mutation Retire($s: ID!, $r: Int!) { retire(slug: $s, rev: $r) { slug rev body } }"


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _budget(ctx: Any, cap: float) -> float:
    """A wait bound inside what the runner still allows, never below a small floor."""
    left = ctx.time_left()
    return max(5.0, min(cap, (cap if left is None else left) - 30.0))


def _tls(verify: Any) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _retire(ctx: Any, url: str, slug: str, rev: int) -> dict:
    """Send the signed retire mutation to the published GraphQL endpoint; the decoded body."""
    target = ctx.endpoint_url(url)
    body = json.dumps({"query": RETIRE, "variables": {"s": slug, "r": rev}})
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=target, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    http = urllib.request.Request(target, data=body.encode(), method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(http, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, **json.loads(exc.read() or b"{}")}


def _retire_once_role_works(ctx: Any, url: str, slug: str, rev: int) -> dict:
    """The first mutation, re-sent (at most 8 times) only while the new role cannot yet be used."""
    end = time.monotonic() + _budget(ctx, 120.0)
    answer: dict = {}
    for attempt in range(8):
        answer = _retire(ctx, url, slug, rev)
        text = json.dumps(answer.get("errors") or []).lower()
        if "not authorized" not in text and "assume" not in text and "security token" not in text:
            return answer
        if time.monotonic() > end:
            break
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    return answer


def _wire(ctx: Any) -> tuple[Any, str, str]:
    """A table, a role AppSync assumes on it, and a signed API whose retire field deletes from it."""
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-cdel-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "slug", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "slug", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-cdel-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # GetItem is the read AppSync makes after a failed condition to compare with the desired result.
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["dynamodb:DeleteItem", "dynamodb:GetItem"], "Resource": table_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="conditional-delete", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="conditional-delete"),
                             "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-cdel-api-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _budget(ctx, 120.0)
    status: dict = {}
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            break
        if status["status"] == "FAILED" or time.monotonic() > end:
            raise AssertionError(f"schema did not become active; last status {status!r}")
        time.sleep(2)

    appsync.create_data_source(apiId=api_id, name="docs", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="docs"), "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="retire", dataSourceName="docs",
                            kind="UNIT", requestMappingTemplate=REQUEST, responseMappingTemplate=RESPONSE)
    ctx.on_cleanup(_teardown(lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="retire"),
                             "NotFoundException"))
    return ddb, table, api["uris"]["GRAPHQL"]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """A VTL DeleteItem whose condition names a stale revision is refused and keeps the item, while a
    failed condition on an item that is already gone is treated as success, as its desired result holds.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-condition-expressions.html
    """
    ddb, table, url = _wire(ctx)

    def stored(slug: str) -> dict | None:
        return ddb.get_item(TableName=table, Key={"slug": {"S": slug}}, ConsistentRead=True).get("Item")

    ddb.put_item(TableName=table, Item={"slug": {"S": "kept"}, "rev": {"N": "2"}, "body": {"S": "second draft"}})
    ddb.put_item(TableName=table, Item={"slug": {"S": "spare"}, "rev": {"N": "1"}, "body": {"S": "only draft"}})

    control = _retire_once_role_works(ctx, url, "spare", 1)
    assert not control.get("errors"), f"the delete naming the stored revision answered errors: {control!r}"
    assert control["data"]["retire"] == {"slug": "spare", "rev": 1, "body": "only draft"}, (
        f"the matching delete returned {control['data']!r}"
    )
    assert stored("spare") is None, "the delete naming the stored revision left the item in the table"

    stale = _retire(ctx, url, "kept", 1)
    errors = stale.get("errors") or []
    assert len(errors) == 1, f"the stale-revision delete was not refused with one error: {stale!r}"
    got = (errors[0].get("errorType"), errors[0]["message"].split(" (Service: ")[0])
    assert got == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"the stale-revision delete answered {got!r}"
    )
    assert stale.get("data") == {"retire": None}, f"the refused delete still returned data {stale.get('data')!r}"
    assert stored("kept") == {"slug": {"S": "kept"}, "rev": {"N": "2"}, "body": {"S": "second draft"}}, (
        f"the refused delete changed the item to {stored('kept')!r}"
    )

    gone = _retire(ctx, url, "spare", 1)
    assert not gone.get("errors"), f"the conditional delete of an absent item answered errors: {gone!r}"
    assert gone["data"] == {"retire": None}, f"the conditional delete of an absent item returned {gone['data']!r}"
    assert stored("spare") is None, "the conditional delete of an absent item wrote an item"

    fixed = _retire(ctx, url, "kept", 2)
    assert not fixed.get("errors"), f"the delete naming the current revision answered errors: {fixed!r}"
    assert fixed["data"]["retire"] == {"slug": "kept", "rev": 2, "body": "second draft"}, (
        f"the current-revision delete returned {fixed['data']!r}"
    )
    assert stored("kept") is None, "the delete naming the current revision left the item in the table"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
