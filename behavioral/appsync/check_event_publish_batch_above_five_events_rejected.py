"""event-publish-batch-above-five-events-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-publish-batch-above-five-events-rejected"
GROUP = "event-publish"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]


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


def _handler(table: str) -> str:
    """onPublish writes one item per published event, keyed by the event's own `key` field."""
    return (
        "import { util } from '@aws-appsync/utils';\n"
        "export const onPublish = {\n"
        "  request(ctx) {\n"
        "    return {\n"
        "      operation: 'BatchPutItem',\n"
        f"      tables: {{ '{table}': ctx.events.map((e) => util.dynamodb.toMapValues("
        "{ pk: e.payload.key })) },\n"
        "    };\n"
        "  },\n"
        "  response(ctx) {\n"
        "    return ctx.events;\n"
        "  },\n"
        "};\n"
    )


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _publish(ctx, url: str, key: str, channel: str, keys: list[str]):
    """POST one batch to the Event API's HTTP endpoint; (status, parsed body)."""
    body = json.dumps({
        "channel": channel,
        "events": [json.dumps({"key": k}) for k in keys],
    }).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode() or "null")


def _stored(ddb, table: str) -> set[str]:
    keys, start = set(), None
    while True:
        kwargs = {"TableName": table, "ConsistentRead": True}
        if start:
            kwargs["ExclusiveStartKey"] = start
        page = ddb.scan(**kwargs)
        keys.update(item["pk"]["S"] for item in page["Items"])
        start = page.get("LastEvaluatedKey")
        if not start:
            return keys


def _create_source(appsync, api_id: str, table: str, region: str, role_arn: str) -> None:
    """CreateDataSource, retrying only while the new role is still propagating."""
    delay = 2.0
    for attempt in range(8):
        try:
            appsync.create_data_source(
                apiId=api_id, name="sink", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                dynamodbConfig={"tableName": table, "awsRegion": region},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay *= 2


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A publish of five events is accepted and its handler stores all five, while a publish of six,
    one past the fixed per-request batch size, is refused whole and none of the six is stored.

    Reference: https://docs.aws.amazon.com/general/latest/gr/appsync.html
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-evbatch-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-evbatch-role-")[:64]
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
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, "sink-write"), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="sink-write",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "dynamodb:BatchWriteItem",
                "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}",
            }],
        }),
    )

    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evbatch-api-"),
        eventConfig={
            "authProviders": _KEY_AUTH,
            "connectionAuthModes": _KEY_AUTH,
            "defaultPublishAuthModes": _KEY_AUTH,
            "defaultSubscribeAuthModes": _KEY_AUTH,
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real batch publisher")["apiKey"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["id"]: appsync.delete_api_key(apiId=api_id, id=kid), "NotFoundException",
    ))

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    _create_source(appsync, api_id, table, ctx.region, role_arn)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="sink"), "NotFoundException",
    ))
    appsync.create_channel_namespace(
        apiId=api_id, name="orders", codeHandlers=_handler(table),
        handlerConfigs={"onPublish": {"behavior": "CODE", "integration": {"dataSourceName": "sink"}}},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name="orders"), "NotFoundException",
    ))

    url = ctx.endpoint_url(api["dns"]["HTTP"]) + "/event"
    five = [f"accepted-{i}" for i in range(5)]
    # A new API, key and namespace reach the data plane after a short propagation delay;
    # a server error is never retried.
    delay = 2.0
    for attempt in range(8):
        status, body = _publish(ctx, url, key["id"], "/orders/batch", five)
        if status == 200 or status >= 500 or attempt == 7:
            break
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    assert status == 200, f"a five-event publish answered {status}: {body!r}"
    assert body["failed"] == [], f"a five-event publish reported failures: {body!r}"
    assert len(body["successful"]) == 5, f"five events, {len(body['successful'])} successful: {body!r}"

    started = time.monotonic()
    while _stored(ddb, table) != set(five):
        assert time.monotonic() - started < 60, (
            f"the handler stored {sorted(_stored(ddb, table))!r}, expected {five!r}"
        )
        time.sleep(2)
    latency = time.monotonic() - started

    six = [f"refused-{i}" for i in range(6)]
    status, body = _publish(ctx, url, key["id"], "/orders/batch", six)
    assert status == 400, f"a six-event publish answered {status}, expected 400: {body!r}"
    assert body == {"errors": [{
        "errorType": "BadRequestException", "message": "Input exceeded 5 event limit",
    }]}, f"a six-event publish answered {body!r}"

    # Held over three times the control's own store latency, so a late write is still seen.
    window = max(10.0, 3 * latency)
    held = time.monotonic()
    while True:
        stored = _stored(ddb, table)
        assert stored == set(five), (
            f"after the refused six-event batch the table holds {sorted(stored)!r}, "
            f"expected only {five!r}"
        )
        if time.monotonic() - held >= window:
            break
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
