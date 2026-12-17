"""eventbridge-reserved-aws-source-entry-rejected-beside-its-legal-neighbour."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-reserved-aws-source-entry-rejected-beside-its-legal-neighbour"
GROUP = "event-propagation"
SERVICES = ["appsync", "events"]

_RESERVED = "aws.sim2real.depot"
_NEIGHBOUR = "aws-sim2real.depot"
_DETAIL_TYPE = "ParcelShipped"

_SDL = """
type Entry { EventId: String ErrorCode: String ErrorMessage: String }
type Shipment { sawError: Boolean! Entries: [Entry!]! FailedEntryCount: Int! }
type Query { idle: String }
type Mutation { ship(batch: String!): Shipment }
schema { query: Query mutation: Mutation }
"""

# Entry 0 claims a source under the reserved "aws." prefix; entry 1 differs only in the separator.
_RESOLVER = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const parcel = (seq, source) => ({
    source: source, detailType: 'DTYPE', detail: { batch: ctx.args.batch, seq: seq },
  });
  return { operation: 'PutEvents', events: [parcel(0, 'RESERVED'), parcel(1, 'NEIGHBOUR')] };
}

export function response(ctx) {
  if (!ctx.result) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return {
    sawError: ctx.error != null,
    Entries: ctx.result.Entries,
    FailedEntryCount: ctx.result.FailedEntryCount,
  };
}
""".replace("RESERVED", _RESERVED).replace("NEIGHBOUR", _NEIGHBOUR).replace("DTYPE", _DETAIL_TYPE)

_MUTATION = (
    "mutation($b: String!) { ship(batch: $b) { sawError "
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


def _still_absent(ctx, sqs, queue_url: str, batch: str, seq: int, seconds: float) -> list:
    """Envelopes of ``batch``/``seq`` seen over a ``seconds`` window; the caller asserts none."""
    seen: list = []
    end = time.monotonic() + _cap(ctx, seconds)
    while time.monotonic() < end:
        for m in sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            env = json.loads(m["Body"])
            if env.get("detail", {}).get("batch") == batch and env["detail"].get("seq") == seq:
                seen.append(env)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    return seen


def _queue_depth(ctx, sqs, queue_url: str) -> tuple:
    """(visible, in-flight) message counts, read until both settle at 0 or a bounded wait ends."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    end = time.monotonic() + _cap(ctx, 30)
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=names)["Attributes"]
        counts = tuple(int(attrs[n]) for n in names)
        if counts == (0, 0) or time.monotonic() >= end:
            return counts
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:eventing",
    "concern:negative-classes", "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """An AppSync PutEvents entry whose source uses the reserved aws. prefix is refused in its own
    ctx.result entry, while the entry whose source differs only by its separator is delivered.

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
        EventPattern=json.dumps({"detail-type": [_DETAIL_TYPE]}),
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
    began = time.monotonic()
    out = _ship(ctx, requests, api["uris"]["GRAPHQL"], key, batch)
    assert out["sawError"] is False, f"a partly failed PutEvents set ctx.error: {out!r}"
    assert out["FailedEntryCount"] == 1, f"FailedEntryCount was {out['FailedEntryCount']!r}"
    entries = out["Entries"]
    assert len(entries) == 2, f"expected one result per request entry, got {entries!r}"
    refused = (entries[0]["EventId"], entries[0]["ErrorCode"], entries[0]["ErrorMessage"])
    assert refused == (None, "NotAuthorizedForSourceException", "Not authorized for the source."), (
        f"Entries[0] for source {_RESERVED!r} was {entries[0]!r}"
    )
    assert entries[1]["ErrorCode"] is None and entries[1]["EventId"], (
        f"Entries[1] for source {_NEIGHBOUR!r} should be accepted, got {entries[1]!r}"
    )

    landed = _arrivals(ctx, sqs, queue_url, batch, 1, 90)
    latency = time.monotonic() - began
    assert sorted(landed) == [1], f"only seq 1 should land; got seqs {sorted(landed)!r}"
    assert (landed[1]["id"], landed[1]["source"]) == (entries[1]["EventId"], _NEIGHBOUR), (
        f"delivered id/source {(landed[1]['id'], landed[1]['source'])!r} do not match Entries[1]"
    )
    # A refused entry has no delivery to acknowledge, so its absence is observable only over
    # a window, sized from the measured delivery latency of the accepted entry.
    stray = _still_absent(ctx, sqs, queue_url, batch, 0, max(10.0, 3 * latency))
    assert stray == [], f"the entry with a reserved source was delivered: {stray!r}"
    left = _queue_depth(ctx, sqs, queue_url)
    assert left == (0, 0), (
        f"queue still holds (visible, in-flight) {left!r} after the reserved-source entry"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
