"""create-function-unknown-conflict-detection-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-unknown-conflict-detection-rejected"
GROUP = "function-sync-config"
SERVICES = ["appsync"]

_REQUEST = '{"version": "2018-05-29", "operation": "GetItem", "key": {"pk": {"S": "$ctx.args.pk"}}}'
_RESPONSE = "$util.toJson($ctx.result)"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _table(ctx, ddb, prefix: str, keys: list[tuple[str, str]]) -> str:
    """An on-demand table of string keys, deleted at cleanup."""
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k, _ in keys],
        KeySchema=[{"AttributeName": k, "KeyType": kind} for k, kind in keys],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _function_names(appsync, api_id: str) -> set[str]:
    names = set()
    for page in appsync.get_paginator("list_functions").paginate(apiId=api_id):
        names.update(f["name"] for f in page["functions"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateFunction on a DynamoDB data source accepts syncConfig.conflictDetection NONE and
    refuses a value outside VERSION and NONE with BadRequestException, creating no function.
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-fnsync-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    table = _table(ctx, ddb, "sim2real-fnsync-", [("pk", "HASH")])
    delta = _table(ctx, ddb, "sim2real-fnsync-delta-", [("ds_pk", "HASH"), ("ds_sk", "RANGE")])

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fn-sync-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.create_data_source(
        apiId=api_id, name="items", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={
            "tableName": table, "awsRegion": ctx.region, "versioned": True,
            "deltaSyncConfig": {"baseTableTTL": 43200, "deltaSyncTableName": delta,
                                "deltaSyncTableTTL": 1440},
        },
    )

    def create(name: str, detection: str):
        return appsync.create_function(
            apiId=api_id, name=name, dataSourceName="items", functionVersion="2018-05-29",
            requestMappingTemplate=_REQUEST, responseMappingTemplate=_RESPONSE,
            syncConfig={"conflictDetection": detection, "conflictHandler": "NONE"},
        )["functionConfiguration"]

    control = create("detectionNone", "NONE")
    ctx.on_cleanup(_teardown(
        lambda f=control["functionId"]: appsync.delete_function(apiId=api_id, functionId=f),
        "NotFoundException"))
    read = appsync.get_function(apiId=api_id, functionId=control["functionId"])
    detection = read["functionConfiguration"].get("syncConfig", {}).get("conflictDetection")
    assert detection == "NONE", f"the control function stored conflictDetection {detection!r}"

    try:
        made = create("detectionTimestamp", "TIMESTAMP")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(_teardown(
            lambda f=made["functionId"]: appsync.delete_function(apiId=api_id, functionId=f),
            "NotFoundException"))
        raise AssertionError("conflictDetection TIMESTAMP was accepted on CreateFunction")
    assert got == (
        "BadRequestException", "Conflict Detection specified must be a valid Conflict Detection type."
    ), (
        f"conflictDetection TIMESTAMP was refused with {got!r}"
    )

    # a listing may trail the create: wait until the control is listed, then read absence
    deadline = time.monotonic() + 60
    names = _function_names(appsync, api_id)
    while "detectionNone" not in names and time.monotonic() < deadline:
        time.sleep(2)
        names = _function_names(appsync, api_id)
    assert names == {"detectionNone"}, f"the API holds functions {sorted(names)!r} after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
