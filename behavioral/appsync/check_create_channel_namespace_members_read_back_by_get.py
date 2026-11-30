"""create-channel-namespace-members-read-back-by-get."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-namespace-members-read-back-by-get"
GROUP = "channel-namespaces"
SERVICES = ["appsync"]

_IAM = [{"authType": "AWS_IAM"}]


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


def _handler_code(table: str) -> str:
    return (
        "import { util } from '@aws-appsync/utils';\n"
        "export const onPublish = {\n"
        "  request(ctx) {\n"
        "    return {\n"
        "      operation: 'BatchPutItem',\n"
        f"      tables: {{ '{table}': ctx.events.map((e) => util.dynamodb.toMapValues({{ pk: e.id }})) }},\n"
        "    };\n"
        "  },\n"
        "  response(ctx) {\n"
        "    return ctx.events;\n"
        "  },\n"
        "};\n"
    )


def _create_source(appsync, api_id: str, table: str, region: str, role_arn: str) -> None:
    """CreateDataSource, retrying only while the new role is still propagating."""
    delay = 2.0
    for attempt in range(8):
        try:
            appsync.create_data_source(
                apiId=api_id, name="ledger", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                dynamodbConfig={"tableName": table, "awsRegion": region},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay *= 2


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetChannelNamespace returns every member CreateChannelNamespace set, unchanged: name,
    API id, code handlers, a CODE handler bound to a DynamoDB source, both auth-mode overrides, tags."""
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-nsround-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-nsround-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, "ledger-write"), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="ledger-write",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "dynamodb:BatchWriteItem",
                "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}",
            }],
        }),
    )

    api_id = appsync.create_api(
        name=ctx.unique_name("sim2real-nsround-api-"),
        eventConfig={
            "authProviders": [{"authType": "AWS_IAM"}, {"authType": "API_KEY"}],
            "connectionAuthModes": _IAM,
            "defaultPublishAuthModes": _IAM,
            "defaultSubscribeAuthModes": _IAM,
        },
        tags={"sim2real": CHECK},
    )["api"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    _create_source(appsync, api_id, table, ctx.region, role_arn)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="ledger"), "NotFoundException",
    ))

    sent = {
        "apiId": api_id,
        "name": "ledger-feed",
        "codeHandlers": _handler_code(table),
        "handlerConfigs": {
            "onPublish": {"behavior": "CODE", "integration": {"dataSourceName": "ledger"}},
        },
        "publishAuthModes": [{"authType": "API_KEY"}],
        "subscribeAuthModes": [{"authType": "AWS_IAM"}, {"authType": "API_KEY"}],
        "tags": {"sim2real": CHECK, "team": "ledger"},
    }
    appsync.create_channel_namespace(**sent)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name="ledger-feed"),
        "NotFoundException",
    ))

    got = appsync.get_channel_namespace(apiId=api_id, name="ledger-feed")["channelNamespace"]
    for member, value in sent.items():
        assert member in got, f"GetChannelNamespace omits {member!r}; returned {sorted(got)!r}"
        assert got[member] == value, f"{member}: create sent {value!r}, get returned {got[member]!r}"
    assert got["handlerConfigs"].get("onSubscribe") is None, (
        f"an onSubscribe handler the create never set came back: {got['handlerConfigs']!r}"
    )
    arn = got["channelNamespaceArn"]
    assert arn == f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/channelNamespace/ledger-feed", (
        f"channelNamespaceArn has {arn.count(':')} colons and {arn.count('/')} slashes; expected "
        "arn:aws:appsync:<region>:<account>:apis/<api id>/channelNamespace/ledger-feed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
