"""eventbridge-datasource-offset-time-delivered-as-same-instant."""
from __future__ import annotations

import json
import ssl
import time
from datetime import datetime, timezone
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-datasource-offset-time-delivered-as-same-instant"
GROUP = "eventing"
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

_OFFSET_TIME = "2022-01-10T07:00:10+02:00"
_FRACTION_TIME = "2022-01-10T05:00:10.250Z"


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


def _emit_accepted(ctx, url: str, api_key: str, ref: str, at: str) -> dict:
    """Emit ``ref`` at time ``at``, retrying only while the role is still propagating."""
    body: dict = {}
    for attempt in range(10):
        body = _graphql(ctx, url, api_key, ref, at)
        errors = body.get("errors") or []
        if not errors:
            return body["data"]["emit"]
        left = ctx.time_left()
        if not _propagating(errors[0]) or (left is not None and left < 90):
            break
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the time {at!r} was not accepted: {body.get('errors')!r}")


def _utc_seconds(rfc3339: str) -> str:
    """The instant ``rfc3339`` names, in UTC to whole seconds, the form an event envelope carries."""
    instant = datetime.fromisoformat(rfc3339.replace("Z", "+00:00")).astimezone(timezone.utc)
    return instant.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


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


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """An EventBridge resolver event whose RFC3339 time carries a UTC offset or fractional seconds
    reaches the bus's rule target stamped with that instant in UTC, to whole seconds.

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

    for at in (_OFFSET_TIME, _FRACTION_TIME):
        ref = ctx.unique_name("t-")
        result = _emit_accepted(ctx, url, api_key, ref, at)
        assert result["failed"] == 0 and len(result["ids"]) == 1, (
            f"emitting at {at!r} reported {result!r}")
        envelope, _ = _await_ref(ctx, sqs, queue_url, ref, seen)
        assert envelope.get("id") == result["ids"][0], (
            f"the envelope delivered for {at!r} is not the EventId the mutation returned")
        assert envelope.get("time") == _utc_seconds(at), (
            f"time {at!r} was delivered as {envelope.get('time')!r}, expected {_utc_seconds(at)!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
