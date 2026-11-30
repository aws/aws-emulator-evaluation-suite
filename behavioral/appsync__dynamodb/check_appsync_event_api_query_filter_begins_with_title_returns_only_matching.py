"""appsync-event-api-query-filter-begins-with-title-returns-only-matching."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-event-api-query-filter-begins-with-title-returns-only-matching"
GROUP = "event-api-data-source"
SERVICES = ["appsync", "dynamodb"]

# The publish answer is the one channel back to the caller: the handler marks each event as
# failed with the titles its filtered Query returned, joined by '|'.
HANDLER = """import { util } from '@aws-appsync/utils';

export const onPublish = {
  request(ctx) {
    const ask = ctx.events[0].payload;
    const filter = util.transform.toDynamoDBFilterExpression({ title: { beginsWith: ask.title } });
    return {
      operation: 'Query',
      query: {
        expression: '#s = :shelf',
        expressionNames: { '#s': 'shelf' },
        expressionValues: util.dynamodb.toMapValues({ ':shelf': ask.shelf }),
      },
      filter: JSON.parse(filter),
      consistentRead: true,
    };
  },
  response(ctx) {
    if (ctx.error) {
      return ctx.events.map((e) => ({ id: e.id, error: 'FAULT ' + ctx.error.type }));
    }
    const titles = ctx.result.items.map((row) => row.title);
    return ctx.events.map((e) => ({ id: e.id, error: 'titles=' + titles.join('|') }));
  },
};
"""
AUTH = {"authType": "API_KEY"}
EVENT_CONFIG = {
    "authProviders": [AUTH],
    "connectionAuthModes": [AUTH],
    "defaultPublishAuthModes": [AUTH],
    "defaultSubscribeAuthModes": [AUTH],
}
BOOKS = [
    ("b01", "far away"),
    ("b02", "far away land"),
    ("b03", "farther still"),
    ("b04", "near far away"),
    ("b05", "Far away"),
    ("b06", None),
    ("b07", "far awa"),
]


def _teardown(undo, *gone_codes: str):
    """Wrap ``undo`` so only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _bounded(ctx, cap_s: float) -> float:
    return max(5.0, min(cap_s, (ctx.time_left() or 300.0) - 30.0))


def _poll(ctx, read, ok, cap_s: float, label: str):
    """Read until ``ok(value)``; raise with the last value once the bounded budget is spent."""
    stop = time.monotonic() + _bounded(ctx, cap_s)
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} not reached; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _drop_event_api(ctx, appsync, api_id: str) -> None:
    """Delete the Event API and wait for it to read as gone, so its role outlives it."""
    appsync.delete_api(apiId=api_id)

    def absent():
        try:
            appsync.get_api(apiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _poll(ctx, absent, bool, 60, f"deletion of Event API {api_id}")


def _publish(ctx, host: str, api_key: str, channel: str, ask: dict) -> tuple:
    """One event to the HTTP publish endpoint; returns the status and the decoded answer."""
    base, extra = ctx.endpoint_route(host)
    resp = requests.post(
        f"{base}/event",
        json={"channel": channel, "events": [json.dumps(ask)]},
        headers={"x-api-key": api_key, "content-type": "application/json", **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, {"text": resp.text[:300]}


def _titles(answer: tuple):
    """The titles the handler reported, or None when the answer carries no report yet."""
    status, body = answer
    failed = body.get("failed") if isinstance(body, dict) else None
    if status != 200 or not failed:
        return None
    text = str(failed[0].get("message", ""))
    if not text.startswith("titles="):
        return None
    listed = text[len("titles="):]
    return sorted(listed.split("|")) if listed else []


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An Event API handler's Query with a filter from util.transform.toDynamoDBFilterExpression
    returns only the partition's items whose title begins with the given text, case-sensitively.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/dynamodb-filter.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-eqf-")
    table_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "shelf", "AttributeType": "S"},
                              {"AttributeName": "book", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "shelf", "KeyType": "HASH"},
                   {"AttributeName": "book", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=labels,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
          lambda s: s == "ACTIVE", 120, "table ACTIVE")

    shelf, elsewhere = ctx.unique_name("shelf-a-"), ctx.unique_name("shelf-b-")
    for book, title in BOOKS:
        item = {"shelf": {"S": shelf}, "book": {"S": book}}
        if title is not None:
            item["title"] = {"S": title}
        ddb.put_item(TableName=table, Item=item)
    ddb.put_item(TableName=table, Item={"shelf": {"S": elsewhere}, "book": {"S": "b99"},
                                        "title": {"S": "far away elsewhere"}})

    role = ctx.unique_name("sim2real-xsvc-eqf-r-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        Tags=labels,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "appsync.amazonaws.com"}}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="query-one-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:Query"],
                           "Resource": table_arn}],
        }),
    )

    api = appsync.create_api(name=ctx.unique_name("sim2real-xsvc-eqf-"),
                             eventConfig=EVENT_CONFIG, tags={"sim2real": CHECK})["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: _drop_event_api(ctx, appsync, api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    source = ctx.unique_name("eqf_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    namespace = ctx.unique_name("eqf-")
    appsync.create_channel_namespace(
        apiId=api_id, name=namespace, codeHandlers=HANDLER,
        handlerConfigs={"onPublish": {"behavior": "CODE",
                                      "integration": {"dataSourceName": source}}},
    )
    dns = api.get("dns") or {}
    assert dns.get("HTTP"), f"the Event API published no HTTP address: {dns!r}"
    channel = f"{namespace}/shelves"

    def ask(on_shelf: str, prefix: str):
        """Publish one lookup; repeat it, at most 10 times, while the new role is not usable."""
        stop = time.monotonic() + _bounded(ctx, 120)
        pause = 2.0
        for _ in range(10):
            answer = _publish(ctx, dns["HTTP"], api_key, channel,
                              {"shelf": on_shelf, "title": prefix})
            if _titles(answer) is not None or time.monotonic() >= stop:
                return answer
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
        return answer

    for on_shelf, prefix in ((shelf, "far away"), (shelf, "far"), (shelf, "Far"),
                             (shelf, "nowhere"), (elsewhere, "far away")):
        answer = ask(on_shelf, prefix)
        if on_shelf == shelf:
            want = sorted(t for _, t in BOOKS if t is not None and t.startswith(prefix))
        else:
            want = ["far away elsewhere"]
        assert _titles(answer) == want, (
            f"titles beginning with {prefix!r}: expected {want!r}, the handler answered {answer!r}"
        )

    stored = ddb.query(
        TableName=table, ConsistentRead=True, KeyConditionExpression="shelf = :s",
        ExpressionAttributeValues={":s": {"S": shelf}},
    )["Items"]
    assert sorted(i["book"]["S"] for i in stored) == sorted(b for b, _ in BOOKS), (
        f"the filtered reads changed the shelf: it now holds {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
