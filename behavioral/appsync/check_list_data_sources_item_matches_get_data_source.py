"""list-data-sources-item-matches-get-data-source."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-data-sources-item-matches-get-data-source"
GROUP = "data-sources"
SERVICES = ["appsync"]

_TAG = {"sim2real": CHECK}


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


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _drop_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _create_ddb_source(appsync, api_id: str, name: str, table: str, region: str, role_arn: str):
    """CreateDataSource for the table, retrying only while the new role is still propagating."""
    delay = 2.0
    for attempt in range(8):
        try:
            return appsync.create_data_source(
                apiId=api_id,
                name=name,
                description="orders table reached through a service role",
                type="AMAZON_DYNAMODB",
                serviceRoleArn=role_arn,
                dynamodbConfig={"tableName": table, "awsRegion": region},
            )["dataSource"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay *= 2
    raise AssertionError("unreachable")


def _listed(appsync, api_id: str) -> list:
    items, token = [], None
    while True:
        kwargs = {"apiId": api_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = appsync.list_data_sources(**kwargs)
        items.extend(page["dataSources"])
        token = page.get("nextToken")
        if not token:
            return items


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each data source's ListDataSources entry carries exactly the members GetDataSource returns,
    with equal values, for a NONE source and a DynamoDB source that has a role and a table."""
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-dsagree-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}"

    role = ctx.unique_name("sim2real-dsagree-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    policy_name = "table-access"
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, policy_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName=policy_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
                "Resource": table_arn,
            }],
        }),
    )

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-dsagree-api-"), authenticationType="AWS_IAM", tags=_TAG,
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    appsync.create_data_source(
        apiId=api_id, name="passthrough", description="local resolver source", type="NONE",
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="passthrough"), "NotFoundException",
    ))
    _create_ddb_source(appsync, api_id, "orders", table, ctx.region, role_arn)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="orders"), "NotFoundException",
    ))

    listed = _listed(appsync, api_id)
    names = [d["name"] for d in listed]
    assert sorted(names) == ["orders", "passthrough"], (
        f"ListDataSources over one-item pages named {names!r}, expected orders and passthrough once each"
    )

    for item in listed:
        got = appsync.get_data_source(apiId=api_id, name=item["name"])["dataSource"]
        assert set(item) == set(got), (
            f"{item['name']!r}: list members {sorted(item)!r} differ from get members {sorted(got)!r}"
        )
        for member in sorted(got):
            assert item[member] == got[member], (
                f"{item['name']!r}.{member}: list has {item[member]!r}, get has {got[member]!r}"
            )

    by_name = {d["name"]: d for d in listed}
    orders = by_name["orders"]
    assert orders["type"] == "AMAZON_DYNAMODB", f"orders type is {orders['type']!r}"
    assert orders["serviceRoleArn"] == role_arn, "orders serviceRoleArn is not the role the create passed"
    assert orders["dynamodbConfig"]["tableName"] == table, (
        f"orders dynamodbConfig is {orders['dynamodbConfig']!r}, expected the check's table"
    )
    assert orders["dynamodbConfig"]["awsRegion"] == ctx.region, (
        f"orders awsRegion is {orders['dynamodbConfig']['awsRegion']!r}, expected {ctx.region!r}"
    )
    passthrough = by_name["passthrough"]
    assert passthrough["type"] == "NONE", f"passthrough type is {passthrough['type']!r}"
    assert passthrough["description"] == "local resolver source", (
        f"passthrough description is {passthrough['description']!r}"
    )
    assert "serviceRoleArn" not in passthrough, (
        f"a NONE source the create gave no role lists serviceRoleArn {passthrough.get('serviceRoleArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
