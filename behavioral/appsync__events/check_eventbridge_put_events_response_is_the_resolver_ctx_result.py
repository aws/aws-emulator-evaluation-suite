"""eventbridge-put-events-response-is-the-resolver-ctx-result."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-put-events-response-is-the-resolver-ctx-result"
GROUP = "event-propagation"
SERVICES = ["appsync", "events"]

_SOURCE = "sim2real.depot"
_DETAIL_TYPE = "ParcelShipped"

_SDL = """
type Entry { EventId: String ErrorCode: String ErrorMessage: String }
type Shipment {
  sawError: Boolean!
  resultKeys: [String!]!
  entryKeys: [String!]!
  Entries: [Entry!]!
  FailedEntryCount: Int!
}
type Query { idle: String }
type Mutation { ship(batch: String!): Shipment }
schema { query: Query mutation: Mutation }
"""

# Two parcels in one PutEvents; the response handler hands back ctx.result as EventBridge gave it.
_RESOLVER = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const parcel = (seq) => ({
    source: 'SOURCE', detailType: 'DTYPE', detail: { batch: ctx.args.batch, seq: seq },
  });
  return { operation: 'PutEvents', events: [parcel(0), parcel(1)] };
}

export function response(ctx) {
  if (!ctx.result) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return {
    sawError: ctx.error != null,
    resultKeys: Object.keys(ctx.result).sort(),
    entryKeys: ctx.result.Entries.map((e) => Object.keys(e).sort().join(',')),
    Entries: ctx.result.Entries,
    FailedEntryCount: ctx.result.FailedEntryCount,
  };
}
""".replace("SOURCE", _SOURCE).replace("DTYPE", _DETAIL_TYPE)

_MUTATION = (
    "mutation($b: String!) { ship(batch: $b) { sawError resultKeys entryKeys "
    "Entries { EventId ErrorCode ErrorMessage } FailedEntryCount } }"
)


def _teardown(undo, *gone_codes: str):
    """A cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 10.0))


def _post(ctx, requests, url: str, key: str, variables: dict) -> dict:
    target, headers = ctx.endpoint_route(url)
    resp = requests.post(
        target, json={"query": _MUTATION, "variables": variables},
        headers={"x-api-key": key, "Content-Type": "application/json", **headers},
        timeout=30, verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _role_not_usable_yet(error: dict) -> bool:
    """A refusal a new role gives until IAM propagates: AppSync cannot assume it or PutEvents."""
    message = str(error.get("message", ""))
    return message.startswith("Unable to assume role") or "AccessDenied" in str(
        error.get("errorType", "")
    )


def _ship(ctx, requests, url: str, key: str, batch: str) -> dict:
    """Run the mutation, retrying only while the data source role is still propagating."""
    for attempt in range(10):
        body = _post(ctx, requests, url, key, {"b": batch})
        errors = body.get("errors") or []
        if not errors:
            return body["data"]["ship"]
        assert _role_not_usable_yet(errors[0]) and attempt < 9, f"ship failed: {errors!r}"
        time.sleep(min(2 * 2**attempt, 15))
    raise AssertionError("unreachable")


def _arrivals(ctx, sqs, queue_url: str, batch: str, want: int, seconds: float) -> dict:
    """seq -> delivered envelope for ``batch``, polled until ``want`` arrived or time is up."""
    got: dict = {}
    end = time.monotonic() + _cap(ctx, seconds)
    while len(got) < want and time.monotonic() < end:
        msgs = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", [])
        for m in msgs:
            env = json.loads(m["Body"])
            if env.get("detail", {}).get("batch") == batch:
                got[env["detail"]["seq"]] = env
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags(
    "axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing",
    "concern:representation", "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """A successful PutEvents from an EventBridge data source reaches the response handler as
    ctx.result, exactly Entries and FailedEntryCount, with each EventId naming a delivered event.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-eventbridge-js.html
    """
    import requests

    appsync = ctx.client("appsync")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    tag_kv = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-depot-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=tag_kv)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-depot-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    rule = ctx.unique_name("sim2real-xsvc-depot-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, Tags=tag_kv,
        EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(
        lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
    ))
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "depot", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["depot"]),
        "ResourceNotFoundException",
    ))

    role = ctx.unique_name("sim2real-xsvc-depot-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_kv,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "appsync.amazonaws.com"}}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="put-events", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-events"), "NoSuchEntity"
    ))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-depot-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    end = time.monotonic() + _cap(ctx, 120)
    while (status := appsync.get_schema_creation_status(apiId=api_id))["status"] != "SUCCESS":
        assert status["status"] != "FAILED", f"schema creation failed: {status!r}"
        assert time.monotonic() < end, f"schema creation still {status!r}"
        time.sleep(2)
    appsync.create_data_source(
        apiId=api_id, name="depotbus", type="AMAZON_EVENTBRIDGE", serviceRoleArn=role_arn,
        eventBridgeConfig={"eventBusArn": bus_arn},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="ship", dataSourceName="depotbus",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_RESOLVER,
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    batch = uuid.uuid4().hex
    shipped = _ship(ctx, requests, api["uris"]["GRAPHQL"], key, batch)

    assert shipped["sawError"] is False, f"a successful PutEvents set ctx.error: {shipped!r}"
    assert shipped["resultKeys"] == ["Entries", "FailedEntryCount"], (
        f"ctx.result carried keys {shipped['resultKeys']!r}, expected Entries and FailedEntryCount"
    )
    assert shipped["entryKeys"] == ["EventId", "EventId"], (
        f"each accepted entry should carry only EventId; keys were {shipped['entryKeys']!r}"
    )
    assert shipped["FailedEntryCount"] == 0, f"FailedEntryCount was {shipped['FailedEntryCount']!r}"
    ids = [e["EventId"] for e in shipped["Entries"]]
    assert all(isinstance(i, str) and i for i in ids) and len(set(ids)) == 2, (
        f"expected two distinct EventIds, got {ids!r}"
    )

    delivered = _arrivals(ctx, sqs, queue_url, batch, 2, 90)
    assert sorted(delivered) == [0, 1], (
        f"both parcels should reach the rule's queue; seqs delivered {sorted(delivered)!r}"
    )
    for seq in (0, 1):
        env = delivered[seq]
        assert env["id"] == ids[seq], (
            f"Entries[{seq}].EventId {ids[seq]!r} does not name delivered seq {seq} ({env['id']!r})"
        )
        assert (env["source"], env["detail-type"]) == (_SOURCE, _DETAIL_TYPE), (
            f"delivered envelope source/detail-type were {(env['source'], env['detail-type'])!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
