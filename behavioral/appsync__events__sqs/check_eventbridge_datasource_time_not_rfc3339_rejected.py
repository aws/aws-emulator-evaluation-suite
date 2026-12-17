"""eventbridge-datasource-time-not-rfc3339-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-datasource-time-not-rfc3339-rejected"
GROUP = "error-propagation"
SERVICES = ["appsync", "events", "sqs"]

_SDL = """type Query {
  version: String
}
type Emitted {
  failed: Int!
  ids: [String!]!
}
type Mutation {
  emit(ref: ID!, at: String!): Emitted
}
schema {
  query: Query
  mutation: Mutation
}
"""

_SOURCE = "app.shipments"

_EMIT_JS = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutEvents',
    events: [{
      source: '""" + _SOURCE + """',
      detailType: 'ShipmentScanned',
      detail: { ref: ctx.args.ref },
      time: ctx.args.at,
    }],
  };
}
export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return { failed: ctx.result.FailedEntryCount, ids: ctx.result.Entries.map((e) => e.EventId) };
}
"""

_MUTATION = "mutation($r: ID!, $t: String!) { emit(ref: $r, at: $t) { failed ids } }"

_RFC3339 = "2022-01-10T05:00:10Z"
_NOT_RFC3339 = "2022/01/10 05:00:10"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    """The TLS context ``ctx.http_verify`` asks for: verified, unverified or a CA bundle path."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _graphql(ctx, url: str, api_key: str, ref: str, at: str) -> dict:
    """POST the emit mutation and return the parsed body; any HTTP status but 200 fails."""
    routed, route_headers = ctx.endpoint_route(url)
    req = urllib.request.Request(
        routed,
        data=json.dumps({"query": _MUTATION, "variables": {"r": ref, "t": at}}).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "x-api-key": api_key, **route_headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    assert status == 200, f"the GraphQL endpoint answered HTTP {status}: {raw[:300]!r}"
    return json.loads(raw)


def _propagating(error: dict) -> bool:
    """True for the refusals a just-created data source role gives until IAM propagates it."""
    kind, message = error.get("errorType"), error.get("message") or ""
    return (kind == "Unauthorized" and "Unable to assume role" in message) or (
        kind == "EventBridge:AccessDeniedException") or (
        kind == "EventBridge:EventBridgeException"
        and "The security token included in the request is invalid" in message)


def _emit_accepted(ctx, url: str, api_key: str, ref: str) -> dict:
    """Emit ``ref`` with an RFC3339 time, retrying only while the role is still propagating."""
    body: dict = {}
    for attempt in range(10):
        body = _graphql(ctx, url, api_key, ref, _RFC3339)
        errors = body.get("errors") or []
        if not errors:
            return body["data"]["emit"]
        left = ctx.time_left()
        if not _propagating(errors[0]) or (left is not None and left < 90):
            break
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"an RFC3339 time was not accepted: {body.get('errors')!r}")


def _drain(sqs, queue_url: str, seconds: float) -> list[dict]:
    """Every event envelope received from the queue over ``seconds`` (each message deleted)."""
    seen: list[dict] = []
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        wait = max(1, min(5, int(end - time.monotonic())))
        for msg in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=wait).get("Messages", []):
            seen.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


def _await_ref(ctx, sqs, queue_url: str, ref: str, seen: list[dict]) -> tuple[dict, float]:
    """Drain until the envelope carrying ``ref`` arrives: (envelope, seconds waited)."""
    started = time.monotonic()
    deadline = started + min(90.0, max(10.0, (ctx.time_left() or 300) - 60))
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, queue_url, 5))
        hits = [e for e in seen if e.get("detail", {}).get("ref") == ref]
        if hits:
            return hits[0], time.monotonic() - started
    raise AssertionError("an accepted event never reached the rule's queue")


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """An EventBridge resolver event whose time is not an RFC3339 timestamp fails the mutation and
    emits nothing, while an RFC3339 time is delivered with that exact time on the envelope.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-eventbridge-js.html
    """
    appsync = ctx.client("appsync")
    events = ctx.client("events")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-ebtime-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-xsvc-ebtime-")
    bus_arn = events.create_event_bus(Name=bus, Tags=tag_list)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda b=bus: events.delete_event_bus(Name=b),
                             "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-ebtime-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=tag_list,
                               EventPattern=json.dumps({"source": [_SOURCE]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda r=rule: events.remove_targets(Rule=r, EventBusName=bus, Ids=["queue"]),
        "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-xsvc-ebtime-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tag_list,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: _delete_role(iam, n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="put-to-bus", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}],
    }))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-ebtime-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    status = {}
    schema_deadline = time.monotonic() + min(90.0, max(10.0, (ctx.time_left() or 300) - 120))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > schema_deadline:
            break
        time.sleep(1)
    assert status.get("status") == "SUCCESS", f"schema creation ended as {status!r}"
    appsync.create_data_source(apiId=api_id, name="shipments_bus", type="AMAZON_EVENTBRIDGE",
                               serviceRoleArn=role_arn, eventBridgeConfig={"eventBusArn": bus_arn})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="emit",
                            dataSourceName="shipments_bus", code=_EMIT_JS,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = api["uris"]["GRAPHQL"]
    seen: list[dict] = []

    # Positive control: an RFC3339 time is accepted and carried onto the delivered envelope.
    first_ref = ctx.unique_name("first-")
    first = _emit_accepted(ctx, url, api_key, first_ref)
    assert first["failed"] == 0 and len(first["ids"]) == 1, f"the control emit reported {first!r}"
    envelope, latency = _await_ref(ctx, sqs, queue_url, first_ref, seen)
    assert envelope.get("time") == _RFC3339, (
        f"the delivered envelope's time is {envelope.get('time')!r}, expected {_RFC3339!r}")
    assert envelope.get("id") == first["ids"][0], (
        "the delivered envelope's id is not the EventId the mutation returned")

    # The one break: the same event with a time that is not an RFC3339 timestamp.
    bad_ref = ctx.unique_name("bad-")
    bad = _graphql(ctx, url, api_key, bad_ref, _NOT_RFC3339)
    refusals = [(e.get("errorType"), e.get("message"), e.get("path")) for e in bad.get("errors") or []]
    assert refusals == [("Code", "The time value is not in correct time format for "
                                 "$[events][0][time]. Please use RFC3339 timestamp format", ["emit"])], (
        f"a non-RFC3339 time was answered with errors {refusals!r}")
    assert bad.get("data") == {"emit": None}, f"the refused mutation still returned {bad.get('data')!r}"

    # Absence: a control sent after the refusal arrives, then the queue is watched for 3x its latency.
    after_ref = ctx.unique_name("after-")
    _emit_accepted(ctx, url, api_key, after_ref)
    _, after_latency = _await_ref(ctx, sqs, queue_url, after_ref, seen)
    seen.extend(_drain(sqs, queue_url, max(10.0, 3 * max(latency, after_latency))))
    leaked = [e for e in seen if e.get("detail", {}).get("ref") == bad_ref]
    assert leaked == [], f"{len(leaked)} event(s) of the refused mutation reached the queue"
    # Second observable: every received message was deleted, so the queue itself holds none.
    depth = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"after the window the queue still reports {depth!r}")

    # Restore: the identical event with an RFC3339 time is accepted and delivered.
    restored = _emit_accepted(ctx, url, api_key, bad_ref)
    assert restored["failed"] == 0 and len(restored["ids"]) == 1, (
        f"the repaired emit reported {restored!r}")
    repaired, _ = _await_ref(ctx, sqs, queue_url, bad_ref, seen)
    assert repaired.get("time") == _RFC3339, (
        f"the repaired event's envelope time is {repaired.get('time')!r}, expected {_RFC3339!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
