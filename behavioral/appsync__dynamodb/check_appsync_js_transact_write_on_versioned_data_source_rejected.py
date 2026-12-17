"""appsync-js-transact-write-on-versioned-data-source-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-write-on-versioned-data-source-rejected"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { unused: String }
type Mutation {
  detected(id: ID!): AWSJSON
  versionedOnly(id: ID!): AWSJSON
  plain(id: ID!): AWSJSON
}
schema { query: Query mutation: Mutation }
"""

# Every field runs this TransactWriteItems handler on one table: `detected` through the versioned
# data source with VERSION conflict detection, `versionedOnly` through it without, and `plain`
# through an unversioned data source.
RESOLVER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'TransactWriteItems',
    transactItems: [{
      table: '__TABLE__',
      operation: 'PutItem',
      key: util.dynamodb.toMapValues({ id: ctx.args.id }),
      attributeValues: util.dynamodb.toMapValues({ shelf: 'north' }),
    }],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys;
}
"""

SYNC = {"conflictDetection": "VERSION", "conflictHandler": "OPTIMISTIC_CONCURRENCY"}
REFUSED = ("Code", "Unsupported operation 'TransactWriteItems'. Datasource Versioning only "
           "supports the following operations (TransactGetItems,PutItem,BatchGetItem,Scan,Query,"
           "GetItem,DeleteItem,UpdateItem,Sync)")
PROPAGATING = ("not authorized", "security token included in the request is invalid")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _make_table(ctx, ddb, prefix: str, keys: list) -> tuple[str, str]:
    """An on-demand table keyed on the string attributes ``keys`` (hash, then range); its ARN."""
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[{"AttributeName": k, "KeyType": kind} for k, kind in zip(keys, ("HASH", "RANGE"))],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _wait_schema(ctx, appsync, api_id: str) -> None:
    """Poll the schema build until it settles, inside the check's own budget."""
    stop = time.monotonic() + min(180.0, max(30.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] == "SUCCESS":
            return
        assert status["status"] != "FAILED", f"schema build failed: {status!r}"
        assert time.monotonic() < stop, f"schema build never settled: {status!r}"
        time.sleep(2)


def _mutate(ctx, url: str, api_key: str, field: str, item_id: str) -> dict:
    """POST ``mutation { <field>(id) }`` and return the decoded GraphQL body."""
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": f"mutation M($id: ID!) {{ {field}(id: $id) }}", "variables": {"id": item_id}},
        headers={"x-api-key": api_key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _mutate_when_role_usable(ctx, url: str, api_key: str, field: str, item_id: str) -> dict:
    """The first write, repeated with backoff while the fresh role is not yet assumable."""
    pause = 1.0
    body = {}
    for _ in range(8):
        body = _mutate(ctx, url, api_key, field, item_id)
        errors = body.get("errors") or []
        # A role created moments ago is refused in these forms until IAM has propagated it.
        if not any(e.get("errorType") == "Unauthorized"
                   or any(m in (e.get("message") or "") for m in PROPAGATING) for e in errors):
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _only_error(body: dict) -> tuple:
    """``(errorType, message)`` of the single GraphQL error, cut before any service suffix."""
    errors = body.get("errors")
    if not errors:
        raise AssertionError(f"expected the write to be refused, but it answered {body!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems resolver on a versioned data source is refused and writes nothing, with
    VERSION conflict detection or without; the same handler on an unversioned source writes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/conflict-detection-and-resolution.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    base, base_arn = _make_table(ctx, ddb, "sim2real-xsvc-twcd-", ["id"])
    delta, delta_arn = _make_table(ctx, ddb, "sim2real-xsvc-twcd-delta-", ["ds_pk", "ds_sk"])

    role = ctx.unique_name("sim2real-xsvc-twcd-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="shelf-writes",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                           "dynamodb:DeleteItem", "dynamodb:ConditionCheckItem"],
                "Resource": [base_arn, delta_arn],
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="shelf-writes"), "NoSuchEntity"
    ))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-twcd-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    _wait_schema(ctx, appsync, api_id)

    appsync.create_data_source(
        apiId=api_id,
        name="versioned",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={
            "tableName": base,
            "awsRegion": ctx.region,
            "versioned": True,
            "deltaSyncConfig": {"baseTableTTL": 30, "deltaSyncTableName": delta,
                                "deltaSyncTableTTL": 30},
        },
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="versioned"), "NotFoundException"
    ))
    appsync.create_data_source(
        apiId=api_id,
        name="unversioned",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="unversioned"), "NotFoundException"
    ))
    code = RESOLVER.replace("__TABLE__", base)
    wiring = (
        ("plain", "unversioned", {}),
        ("versionedOnly", "versioned", {}),
        ("detected", "versioned", {"syncConfig": SYNC}),
    )
    for field, source, extra in wiring:
        appsync.create_resolver(
            apiId=api_id,
            typeName="Mutation",
            fieldName=field,
            dataSourceName=source,
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=code,
            **extra,
        )
        ctx.on_cleanup(_teardown(
            lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName=f),
            "NotFoundException",
        ))
    stored_sync = appsync.get_resolver(apiId=api_id, typeName="Mutation", fieldName="detected")
    assert stored_sync["resolver"].get("syncConfig", {}).get("conflictDetection") == "VERSION", (
        f"the detected resolver kept sync configuration {stored_sync['resolver'].get('syncConfig')!r}"
    )
    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=key_id), "NotFoundException"
    ))
    url = api.get("uris", {}).get("GRAPHQL")
    assert url, f"the API published no GRAPHQL address: {api.get('uris')!r}"

    control = _mutate_when_role_usable(ctx, url, key_id, "plain", "crate-open")
    assert not control.get("errors"), f"the write through the unversioned source was refused: {control!r}"
    assert json.loads(control["data"]["plain"]) == [{"id": "crate-open"}], (
        f"the write through the unversioned source answered {control['data']!r}"
    )
    written = ddb.get_item(TableName=base, Key={"id": {"S": "crate-open"}}, ConsistentRead=True)
    assert written.get("Item", {}).get("shelf") == {"S": "north"}, (
        f"the write through the unversioned source stored {written.get('Item')!r}"
    )

    refused = _mutate(ctx, url, key_id, "detected", "crate-held")
    assert refused.get("data") == {"detected": None}, (
        f"the write under conflict detection still returned data: {refused.get('data')!r}"
    )
    got = _only_error(refused)
    assert got == REFUSED, f"the write under conflict detection: expected {REFUSED!r}, got {got!r}"

    # The versioned source refuses the operation whether or not the resolver detects conflicts.
    bare = _mutate(ctx, url, key_id, "versionedOnly", "crate-held")
    assert bare.get("data") == {"versionedOnly": None}, (
        f"the versioned write without conflict detection still returned data: {bare.get('data')!r}"
    )
    got = _only_error(bare)
    assert got == REFUSED, (
        f"the versioned write without conflict detection: expected {REFUSED!r}, got {got!r}"
    )
    held = ddb.get_item(TableName=base, Key={"id": {"S": "crate-held"}}, ConsistentRead=True)
    assert "Item" not in held, f"the refused writes still stored {held['Item']!r}"

    again = _mutate(ctx, url, key_id, "plain", "crate-held")
    assert not again.get("errors"), f"the same id through the unversioned source was refused: {again!r}"
    stored = ddb.get_item(TableName=base, Key={"id": {"S": "crate-held"}}, ConsistentRead=True)
    assert stored.get("Item", {}).get("shelf") == {"S": "north"}, (
        f"the same id through the unversioned source stored {stored.get('Item')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
