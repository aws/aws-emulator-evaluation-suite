"""appsync-conditional-put-rejects-differing-overwrite-and-absorbs-identical-repeat."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-conditional-put-rejects-differing-overwrite-and-absorbs-identical-repeat"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Badge {
  id: ID!
  title: String
}
type Query { ping: String }
type Mutation { claim(id: ID!, title: String!): Badge }
schema { query: Query mutation: Mutation }
"""

# The write lands only while no item holds the key.
CLAIM_REQUEST = """{
  "version": "2017-02-28",
  "operation": "PutItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "attributeValues": { "title": $util.dynamodb.toDynamoDBJson($ctx.args.title) },
  "condition": { "expression": "attribute_not_exists(id)" }
}"""

CLAIM_RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

CLAIM = "mutation C($id: ID!, $t: String!) { claim(id: $id, title: $t) { id title } }"


def _drop(undo, *gone):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _wait(ctx, read, ok, what, cap_s=120.0):
    """Read every 2 s until ``ok`` holds, within the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    end = time.monotonic() + budget
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {seen!r}")
        time.sleep(2)


def _tls(verify):
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _graphql(ctx, url, key, document, variables):
    """POST one GraphQL document with the API key; the decoded body, whatever the status."""
    body = json.dumps({"query": document, "variables": variables}).encode()
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raise AssertionError(f"GraphQL POST answered HTTP {exc.code}: {exc.read()[:300]!r}")


def _role_not_ready(answer):
    """True while AppSync cannot yet use the new service role, so nothing reached the table."""
    errors = answer.get("errors") or []
    if len(errors) != 1:
        return False
    kind = errors[0].get("errorType") or ""
    text = errors[0].get("message") or ""
    return (kind == "Unauthorized" and "assume role" in text) or (
        kind.startswith("DynamoDB:") and ("AccessDenied" in kind or "security token" in text)
    )


def _send(ctx, url, key, document, variables):
    """Send, again only while the service role is propagating: at most 10 tries, backing off."""
    pause = 1.0
    for _ in range(10):
        answer = _graphql(ctx, url, key, document, variables)
        left = ctx.time_left()
        if not _role_not_ready(answer) or (left is not None and left < 40):
            return answer
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return answer




def _stored(ddb, table, item_id):
    return ddb.get_item(TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A PutItem resolver conditioned on attribute_not_exists writes a new key, treats an identical
    repeat as success, and rejects a differing overwrite with ConditionalCheckFailed, item kept.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-condition-expressions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-claim-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
    )
    ctx.on_cleanup(_drop(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    table_arn = _wait(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                      lambda t: t["TableStatus"] == "ACTIVE", "the table becoming ACTIVE")["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-claim-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=label)["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # GetItem is how the resolver reads the stored item after a failed condition.
    iam.put_role_policy(RoleName=role, PolicyName="claims", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
            "Resource": table_arn}]}))
    ctx.on_cleanup(_drop(lambda: iam.delete_role_policy(RoleName=role, PolicyName="claims"),
                         "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-claim-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    built = _wait(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                  lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation finishing")
    assert built["status"] == "SUCCESS", f"schema creation ended {built!r}"
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))

    source = ctx.unique_name("claims_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_drop(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                         "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="claim",
                            dataSourceName=source, requestMappingTemplate=CLAIM_REQUEST,
                            responseMappingTemplate=CLAIM_RESPONSE)
    ctx.on_cleanup(_drop(lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation",
                                                         fieldName="claim"), "NotFoundException"))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    badge = ctx.unique_name("badge-")
    won = _send(ctx, url, key, CLAIM, {"id": badge, "t": "gold"})
    assert won.get("data") == {"claim": {"id": badge, "title": "gold"}} and not won.get("errors"), (
        f"the first conditional put on a free key must succeed; got {won!r}"
    )
    assert _stored(ddb, table, badge) == {"id": {"S": badge}, "title": {"S": "gold"}}, (
        f"the first put did not store the item: {_stored(ddb, table, badge)!r}"
    )

    repeat = _send(ctx, url, key, CLAIM, {"id": badge, "t": "gold"})
    assert repeat.get("data") == {"claim": {"id": badge, "title": "gold"}} and not repeat.get("errors"), (
        f"a failed condition whose stored item equals the attempted write must read as success; "
        f"got {repeat!r}"
    )

    clash = _send(ctx, url, key, CLAIM, {"id": badge, "t": "silver"})
    errors = clash.get("errors") or []
    assert clash.get("data") == {"claim": None} and len(errors) == 1, (
        f"a differing overwrite of an existing key must fail the field with one error; got {clash!r}"
    )
    # The message goes on with the DynamoDB service name and a per-request id.
    headline = (errors[0].get("message") or "").split(" (Service: ")[0]
    got = (errors[0].get("errorType"), headline)
    assert got == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"the refused overwrite answered {got!r}"
    )
    assert _stored(ddb, table, badge) == {"id": {"S": badge}, "title": {"S": "gold"}}, (
        f"the refused overwrite changed the stored item: {_stored(ddb, table, badge)!r}"
    )

    other = ctx.unique_name("badge-")
    control = _send(ctx, url, key, CLAIM, {"id": other, "t": "silver"})
    assert control.get("data") == {"claim": {"id": other, "title": "silver"}}, (
        f"the same write on a free key must succeed; got {control!r}"
    )
    assert _stored(ddb, table, other) == {"id": {"S": other}, "title": {"S": "silver"}}, (
        f"the control put did not store its item: {_stored(ddb, table, other)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
