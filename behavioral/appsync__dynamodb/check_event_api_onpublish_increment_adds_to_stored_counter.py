"""event-api-onpublish-increment-adds-to-stored-counter."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-api-onpublish-increment-adds-to-stored-counter"
GROUP = "event-api-data-source"
SERVICES = ["appsync", "dynamodb"]

# The handler hands the updated item, or the refusal with its request id cut off, back to the
# publisher as the event's error text, so the HTTP publish response carries what UpdateItem did.
HANDLER = """import * as ddb from '@aws-appsync/utils/dynamodb';

export const onPublish = {
  request(ctx) {
    const { id, by } = ctx.events[0].payload;
    return ddb.update({ key: { id }, update: { hits: ddb.operations.increment(by) } });
  },
  response(ctx) {
    if (ctx.error) {
      const why = ctx.error.message.split(' (Service:')[0];
      return ctx.events.map((e) => ({ ...e, error: 'ERR ' + ctx.error.type + ' | ' + why }));
    }
    const r = ctx.result;
    return ctx.events.map((e) => ({ ...e, error: 'hits=' + r.hits + ' title=' + r.title }));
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


def _hash_table(ctx, ddb, prefix: str, tag_list: list) -> tuple[str, str]:
    """An on-demand table keyed by the string ``id``, deleted at cleanup; returns (name, arn)."""
    table = ctx.unique_name(prefix)
    arn = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST", Tags=tag_list,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    _wait_for(lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
              lambda s: s == "ACTIVE", budget_s=120, what="table ACTIVE")
    return table, arn


def _namespace_on_table(ctx, table: str, table_arn: str, actions: list, tag_list: list):
    """An Event API whose namespace runs HANDLER against ``table`` through a DynamoDB data source.

    Returns (http_host, api_key, channel). The role is deleted after the API is gone.
    """
    appsync, iam = ctx.client("appsync"), ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-evds-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": [table_arn]}],
    }))

    api = appsync.create_api(name=ctx.unique_name("sim2real-xsvc-evds-"),
                             eventConfig=EVENT_CONFIG, tags={"sim2real": CHECK})["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: _delete_event_api(appsync, api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ds_name = ctx.unique_name("evds_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=ds_name, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    namespace = ctx.unique_name("evds-")
    appsync.create_channel_namespace(
        apiId=api_id, name=namespace, codeHandlers=HANDLER.replace("__TABLE__", table),
        handlerConfigs={"onPublish": {"behavior": "CODE",
                                      "integration": {"dataSourceName": ds_name}}},
    )
    return _http_host(api["dns"]), api_key, f"{namespace}/feed"


def _reported(body: dict) -> list:
    """The per-event texts the handler handed back to the publisher, in publish order."""
    return [f.get("message") for f in sorted(body.get("failed") or [], key=lambda f: f["index"])]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ddb.operations.increment() in an onPublish update() adds to the stored DynamoDB number:
    5 then 3 onto a seeded 7 gives 15, other attributes kept; an item lacking the attribute, and a
    key with no item, are refused and left as they were.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    """
    ddb = ctx.client("dynamodb")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    table, table_arn = _hash_table(ctx, ddb, "sim2real-xsvc-evinc-", tag_list)
    counter = ctx.unique_name("ctr-")
    ddb.put_item(TableName=table, Item={"id": {"S": counter}, "hits": {"N": "7"},
                                        "title": {"S": "keep"}})
    bare = ctx.unique_name("bare-")
    ddb.put_item(TableName=table, Item={"id": {"S": bare}, "title": {"S": "no-counter"}})
    http_host, api_key, channel = _namespace_on_table(
        ctx, table, table_arn, ["dynamodb:UpdateItem"], tag_list)

    def bump(item_id, by):
        """Publish one increment, sent again while the new API, its role or the role's policy
        is not yet in effect; none of those refusals writes, so a resend writes nothing twice.
        """
        def served(res):
            body = res[1]
            if any(e.get("errorType") == "ResourceNotFoundException"
                   for e in body.get("errors") or []):
                return False
            return not any(str(t).startswith("ERR Unauthorized") or "is not authorized to" in str(t)
                           for t in _reported(body))

        return _wait_for(
            lambda: _publish(ctx, http_host, api_key, channel, [{"id": item_id, "by": by}]),
            served, budget_s=min(120, ctx.time_left()), what="the new Event API serving")

    status, body = bump(counter, 5)
    assert status == 200 and _reported(body) == ["hits=12 title=keep"], (
        f"incrementing 7 by 5 returned {body!r}, expected the updated item hits=12 title=keep"
    )

    status, body = bump(counter, 3)
    assert status == 200 and _reported(body) == ["hits=15 title=keep"], (
        f"incrementing 12 by 3 answered HTTP {status}: {body!r}, expected hits=15 title=keep"
    )

    item = ddb.get_item(TableName=table, Key={"id": {"S": counter}}, ConsistentRead=True)["Item"]
    assert item == {"id": {"S": counter}, "hits": {"N": "15"}, "title": {"S": "keep"}}, (
        f"DynamoDB holds {item!r} after the two increments, expected hits N 15 and title kept"
    )

    missing = (
        "ERR DynamoDB:DynamoDbException | "
        "The provided expression refers to an attribute that does not exist in the item"
    )
    status, body = bump(bare, 2)
    assert status == 200, f"incrementing an item without hits answered HTTP {status}: {body!r}"
    assert _reported(body) == [missing], (
        f"incrementing hits on a stored item that lacks it was not refused as expected: {body!r}"
    )
    kept = ddb.get_item(TableName=table, Key={"id": {"S": bare}}, ConsistentRead=True)["Item"]
    assert kept == {"id": {"S": bare}, "title": {"S": "no-counter"}}, (
        f"the refused increment changed the item lacking hits: {kept!r}, expected only id and title"
    )

    fresh = ctx.unique_name("new-")
    status, body = bump(fresh, 4)
    assert status == 200, f"incrementing an absent item answered HTTP {status}: {body!r}"
    assert _reported(body) == [missing], (
        f"incrementing a key with no stored item was not refused as expected: {body!r}"
    )
    seen = ddb.get_item(TableName=table, Key={"id": {"S": fresh}}, ConsistentRead=True)
    assert "Item" not in seen, f"the refused increment still created an item: {seen['Item']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
