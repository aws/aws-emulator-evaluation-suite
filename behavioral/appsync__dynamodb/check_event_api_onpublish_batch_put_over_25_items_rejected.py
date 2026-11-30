"""event-api-onpublish-batch-put-over-25-items-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-api-onpublish-batch-put-over-25-items-rejected"
GROUP = "event-api-data-source"
SERVICES = ["appsync", "dynamodb"]

# The handler hands the number of items written, or the refusal with its request id cut off,
# back to the publisher as the event's error text, so the HTTP response carries the outcome.
HANDLER = """import * as ddb from '@aws-appsync/utils/dynamodb';

export const onPublish = {
  request(ctx) {
    const ids = ctx.events[0].payload.ids;
    return ddb.batchPut({ tables: { '__TABLE__': ids.map((id, i) => ({ id, n: i })) } });
  },
  response(ctx) {
    if (ctx.error) {
      // DynamoDB echoes the request objects before ' at '; keep only the constraint it names.
      const msg = ctx.error.message.split(' (Service:')[0];
      const at = msg.lastIndexOf("' at '");
      const why = at >= 0 ? msg.slice(at + 6) : msg;
      return ctx.events.map((e) => ({ ...e, error: 'ERR ' + ctx.error.type + ' | ' + why }));
    }
    const written = ctx.result.data['__TABLE__'].filter((it) => it !== null).length;
    return ctx.events.map((e) => ({ ...e, error: 'stored=' + written }));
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


def _ids_with(ddb, table: str, prefix: str) -> list:
    """Every stored id starting with ``prefix``, across all scan pages."""
    found = []
    for page in ddb.get_paginator("scan").paginate(
        TableName=table, ConsistentRead=True,
        FilterExpression="begins_with(id, :p)", ExpressionAttributeValues={":p": {"S": prefix}},
    ):
        found.extend(i["id"]["S"] for i in page["Items"])
    return sorted(found)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """ddb.batchPut() makes one BatchWriteItem: 25 items are all written, while 26 are refused
    and none of them reaches the DynamoDB table.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    """
    ddb = ctx.client("dynamodb")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    table, table_arn = _hash_table(ctx, ddb, "sim2real-xsvc-evbp-", tag_list)
    http_host, api_key, channel = _namespace_on_table(
        ctx, table, table_arn, ["dynamodb:BatchWriteItem"], tag_list)

    def put_batch(prefix, count):
        ids = [f"{prefix}{i:02d}" for i in range(count)]
        return ids, _publish(ctx, http_host, api_key, channel, [{"ids": ids}])

    at_limit = ctx.unique_name("lim-") + "-"

    def written(res):
        status, body = res[1]
        texts = _reported(body)
        return status == 200 and len(texts) == 1 and str(texts[0]).startswith("stored=")

    # The data-source role is new; a refused BatchWriteItem writes nothing, so the 25-item
    # publish retries until it runs under the role.
    ids, (_, body) = _wait_for(lambda: put_batch(at_limit, 25), written, budget_s=120,
                               what="the onPublish BatchWriteItem running")
    assert _reported(body) == ["stored=25"], f"a 25-item batchPut returned {body!r}"
    assert _ids_with(ddb, table, at_limit) == ids, (
        f"DynamoDB does not hold exactly the 25 batch-put items: "
        f"{_ids_with(ddb, table, at_limit)!r}"
    )

    over = ctx.unique_name("over-") + "-"
    _, (status, body) = put_batch(over, 26)
    assert status == 200, f"the 26-item publish answered HTTP {status}: {body!r}"
    assert _reported(body) == [
        "ERR DynamoDB:DynamoDbException | requestItems' failed to satisfy constraint: "
        "Map value must satisfy constraint: [Member must have length less than or equal to 25, "
        "Member must have length greater than or equal to 1]"
    ], f"a 26-item batchPut was not refused by the 25-item BatchWriteItem limit: {body!r}"
    assert _ids_with(ddb, table, over) == [], (
        f"the refused 26-item batchPut still wrote {_ids_with(ddb, table, over)!r}"
    )
    after = _ids_with(ddb, table, at_limit)
    assert after == ids, f"the refused batch disturbed the 25 earlier items: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
