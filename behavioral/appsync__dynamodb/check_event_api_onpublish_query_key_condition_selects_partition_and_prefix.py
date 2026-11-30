"""event-api-onpublish-query-key-condition-selects-partition-and-prefix."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-api-onpublish-query-key-condition-selects-partition-and-prefix"
GROUP = "event-api-data-source"
SERVICES = ["appsync", "dynamodb"]

# The handler reports the sort keys its Query returned back to the publisher as the event's
# error text, so the HTTP publish response carries exactly what DynamoDB selected.
HANDLER = """import * as ddb from '@aws-appsync/utils/dynamodb';

export const onPublish = {
  request(ctx) {
    const room = ctx.events[0].payload.room;
    return ddb.query({
      query: { room: { eq: room }, msgId: { beginsWith: 'm#' } },
      consistentRead: true,
    });
  },
  response(ctx) {
    if (ctx.error) {
      return ctx.events.map((e) => ({ ...e, error: 'ERR ' + ctx.error.type }));
    }
    const ids = ctx.result.items.map((it) => it.msgId);
    return ctx.events.map((e) => ({ ...e, error: 'found:' + ids.join(',') }));
  },
};
"""

EVENT_CONFIG = {
    "authProviders": [{"authType": "API_KEY"}],
    "connectionAuthModes": [{"authType": "API_KEY"}],
    "defaultPublishAuthModes": [{"authType": "API_KEY"}],
    "defaultSubscribeAuthModes": [{"authType": "API_KEY"}],
}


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


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds, backing off from 1 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _publish(ctx, http_host: str, api_key: str, channel: str, payloads: list) -> tuple:
    """POST the payloads to the Event API's HTTP publish endpoint; returns (status, body)."""
    base, extra = ctx.endpoint_route(http_host)
    body = json.dumps({"channel": channel, "events": [json.dumps(p) for p in payloads]})
    req = urllib.request.Request(
        f"{base}/event", data=body.encode(), method="POST",
        headers={"content-type": "application/json", "x-api-key": api_key, **extra},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw.decode("utf-8", "replace")}


def _delete_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _delete_event_api(appsync, api_id: str) -> None:
    """Delete the Event API and wait until a read reports it gone, so its role outlives it."""
    appsync.delete_api(apiId=api_id)

    def gone():
        try:
            appsync.get_api(apiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _wait_for(gone, bool, budget_s=60, what=f"Event API {api_id} deletion")


def _http_host(dns: dict) -> str:
    host = dns.get("HTTP")
    assert host, f"the Event API published no HTTP endpoint: {dns!r}"
    return host


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An onPublish handler's ddb.query() runs a real DynamoDB Query: the partition key equality
    and sort-key beginsWith select exactly the matching rows, in ascending sort-key order.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-evq-")
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "room", "KeyType": "HASH"},
                   {"AttributeName": "msgId", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "room", "AttributeType": "S"},
                              {"AttributeName": "msgId", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST", Tags=tag_list,
    )["TableDescription"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    _wait_for(lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
              lambda s: s == "ACTIVE", budget_s=120, what="table ACTIVE")

    room_a, room_b = ctx.unique_name("ra-"), ctx.unique_name("rb-")
    rows = [(room_a, "m#2"), (room_a, "m#1"), (room_a, "x#3"), (room_a, "n#4"), (room_b, "m#5")]
    for room, msg in rows:
        ddb.put_item(TableName=table, Item={"room": {"S": room}, "msgId": {"S": msg}})

    role = ctx.unique_name("sim2real-xsvc-evq-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="query", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:Query"],
                       "Resource": [created["TableArn"]]}],
    }))

    api = appsync.create_api(name=ctx.unique_name("sim2real-xsvc-evq-"),
                             eventConfig=EVENT_CONFIG, tags={"sim2real": CHECK})["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: _delete_event_api(appsync, api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    ds_name = ctx.unique_name("evq_ds_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=ds_name, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    namespace = ctx.unique_name("evq-")
    appsync.create_channel_namespace(
        apiId=api_id, name=namespace, codeHandlers=HANDLER,
        handlerConfigs={"onPublish": {"behavior": "CODE",
                                      "integration": {"dataSourceName": ds_name}}},
    )
    http_host = _http_host(api["dns"])
    channel = f"{namespace}/lobby"

    def ask(room):
        return _publish(ctx, http_host, api_key, channel, [{"room": room}])

    def answered(res):
        status, body = res
        failed = body.get("failed") or []
        return status == 200 and bool(failed) and str(failed[0].get("message", "")).startswith(
            "found:")

    # The data-source role is new; publishes retry until the Query runs under it.
    status, body = _wait_for(lambda: ask(room_a), answered, budget_s=120,
                             what="the onPublish Query answering")
    failed = body["failed"]
    assert len(failed) == 1 and body.get("successful") == [], (
        f"one event, reported back by the handler, was expected: {body!r}"
    )
    assert failed[0]["message"] == "found:m#1,m#2", (
        f"Query on room A with beginsWith 'm#' returned {failed[0]['message']!r}, "
        f"expected 'found:m#1,m#2' (x#3, n#4 and room B's m#5 excluded, ascending order)"
    )

    status, body = ask(room_b)
    assert status == 200, f"publish for room B answered HTTP {status}: {body!r}"
    assert [f["message"] for f in body.get("failed", [])] == ["found:m#5"], (
        f"Query on room B returned {body!r}, expected only 'found:m#5'"
    )

    status, body = ask(ctx.unique_name("rz-"))
    assert status == 200, f"publish for an empty room answered HTTP {status}: {body!r}"
    assert [f["message"] for f in body.get("failed", [])] == ["found:"], (
        f"Query on a room with no rows returned {body!r}, expected an empty selection"
    )

    stored = ddb.query(TableName=table, ConsistentRead=True,
                       KeyConditionExpression="room = :r",
                       ExpressionAttributeValues={":r": {"S": room_a}})["Items"]
    assert sorted(i["msgId"]["S"] for i in stored) == ["m#1", "m#2", "n#4", "x#3"], (
        f"the handler's Query changed the table: room A now holds {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
