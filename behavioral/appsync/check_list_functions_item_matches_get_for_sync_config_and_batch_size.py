"""list-functions-item-matches-get-for-sync-config-and-batch-size."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-functions-item-matches-get-for-sync-config-and-batch-size"
GROUP = "functions"
SERVICES = ["appsync"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]

_PUT_REQUEST = """{
  "version": "2018-05-29",
  "operation": "PutItem",
  "key": {"pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk)},
  "attributeValues": {"note": $util.dynamodb.toDynamoDBJson($ctx.args.note)}
}"""
_PUT_RESPONSE = "$util.toJson($ctx.result)"

_JS_PASS = """export function request(ctx) {
  return { operation: "BatchInvoke", payload: ctx.args };
}
export function response(ctx) {
  return ctx.result;
}
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _table(ctx, ddb, name: str, keys: list) -> None:
    """An on-demand table keyed by ``keys`` (hash first); its delete waits until it is gone."""
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[{"AttributeName": k, "KeyType": kt} for k, kt in zip(keys, ("HASH", "RANGE"))],
        BillingMode="PAY_PER_REQUEST",
        Tags=_MARK,
    )

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
        )

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))


def _trust(principal: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        }],
    })


def _handler_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return event\n")
    return buf.getvalue()


def _batch_target(ctx, lam, iam) -> str:
    """A Lambda function the batching source names; it is never invoked. Returns its ARN."""
    role = ctx.unique_name("sim2real-fnsync-fnrole-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"), Tags=_MARK,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-fnsync-fn-")[:64]
    pause = 2.0
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _handler_zip()}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(pause)
            pause *= 2
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException",
    ))
    return arn


def _make_source(appsync, spec: dict) -> None:
    """CreateDataSource, retried with backoff only while the fresh role is not yet passable."""
    pause = 2.0
    for attempt in range(8):
        try:
            appsync.create_data_source(**spec)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(pause)
            pause *= 2


def _listed(appsync, api_id: str) -> dict:
    """Every ListFunctions entry over one-item pages, keyed by functionId."""
    found, token = {}, None
    while True:
        kwargs = {"apiId": api_id, "maxResults": 1, **({"nextToken": token} if token else {})}
        page = appsync.list_functions(**kwargs)
        for fn in page["functions"]:
            found[fn["functionId"]] = fn
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A conflict-detecting function on a versioned DynamoDB source and a batching JS function list
    through ListFunctions with the same syncConfig, maxBatchSize and every other member GetFunction has.
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    base = ctx.unique_name("sim2real-fnsync-")
    delta = ctx.unique_name("sim2real-fnsync-delta-")
    _table(ctx, ddb, base, ["pk"])
    _table(ctx, ddb, delta, ["ds_pk", "ds_sk"])
    target_arn = _batch_target(ctx, lam, iam)

    role = ctx.unique_name("sim2real-fnsync-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_trust("appsync.amazonaws.com"),
        Tags=_MARK,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role, "tables"), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="tables",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query"],
                    "Resource": [f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{t}"
                                 for t in (base, delta)],
                },
                {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": target_arn},
            ],
        }),
    )

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fnsync-api-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    for name in (base, delta):
        ddb.get_waiter("table_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30}
        )
    _make_source(appsync, {
        "apiId": api_id, "name": "versionedNotes", "type": "AMAZON_DYNAMODB",
        "serviceRoleArn": role_arn,
        "dynamodbConfig": {
            "tableName": base, "awsRegion": ctx.region, "versioned": True,
            "deltaSyncConfig": {
                "baseTableTTL": 60, "deltaSyncTableName": delta, "deltaSyncTableTTL": 60,
            },
        },
    })
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="versionedNotes"),
        "NotFoundException",
    ))
    _make_source(appsync, {
        "apiId": api_id, "name": "batchWorker", "type": "AWS_LAMBDA", "serviceRoleArn": role_arn,
        "lambdaConfig": {"lambdaFunctionArn": target_arn},
    })
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="batchWorker"), "NotFoundException",
    ))

    specs = [
        {
            "name": "guardedPut",
            "description": "writes a note under version checks",
            "dataSourceName": "versionedNotes",
            "functionVersion": "2018-05-29",
            "requestMappingTemplate": _PUT_REQUEST,
            "responseMappingTemplate": _PUT_RESPONSE,
            "syncConfig": {"conflictHandler": "OPTIMISTIC_CONCURRENCY",
                           "conflictDetection": "VERSION"},
        },
        {
            "name": "batchedEcho",
            "description": "hands its arguments to the function in batches",
            "dataSourceName": "batchWorker",
            "runtime": {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            "code": _JS_PASS,
            "maxBatchSize": 9,
        },
    ]
    ids = {}
    for spec in specs:
        made = appsync.create_function(apiId=api_id, **spec)["functionConfiguration"]
        ids[spec["name"]] = made["functionId"]
        ctx.on_cleanup(_teardown(
            lambda fid=made["functionId"]: appsync.delete_function(apiId=api_id, functionId=fid),
            "NotFoundException",
        ))

    listed = {}
    for attempt in range(8):
        listed = _listed(appsync, api_id)
        if set(ids.values()) <= set(listed):
            break
        time.sleep(min(2 ** attempt, 10))
    assert sorted(listed) == sorted(ids.values()), (
        f"ListFunctions returned {len(listed)} function(s); "
        f"{len(set(ids.values()) - set(listed))} of the 2 created are missing"
    )

    for spec in specs:
        fid = ids[spec["name"]]
        got = appsync.get_function(apiId=api_id, functionId=fid)["functionConfiguration"]
        for member, value in spec.items():
            assert got.get(member) == value, (
                f"{spec['name']}.{member}: the create set {value!r}, GetFunction has {got.get(member)!r}"
            )
        item = listed[fid]
        differing = sorted(k for k in set(item) | set(got) if item.get(k) != got.get(k))
        assert differing == [], (
            f"{spec['name']}: ListFunctions and GetFunction differ on {differing!r}: "
            f"list={ {k: item.get(k) for k in differing}!r} get={ {k: got.get(k) for k in differing}!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
