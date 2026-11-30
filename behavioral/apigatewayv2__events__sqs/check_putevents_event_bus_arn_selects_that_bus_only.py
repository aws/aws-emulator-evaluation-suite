"""putevents-event-bus-arn-selects-that-bus-only."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "putevents-event-bus-arn-selects-that-bus-only"
GROUP = "first-class-integrations"
SERVICES = ["apigatewayv2", "events", "sqs"]

_TAG = "sim2real"
_SOURCE = "com.example.inventory"
_DETAIL_TYPE = "StockAdjusted"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bus(ctx, events, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-arnbus{label}-")
    arn = events.create_event_bus(Name=name, Tags=[{"Key": _TAG, "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException")
    )
    return name, arn


def _queue_behind_rule(ctx, events, sqs, bus: str) -> str:
    """A queue receiving every event of ``_SOURCE`` on ``bus``; returns the queue URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-arnq-"), tags={_TAG: CHECK})[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule = ctx.unique_name("sim2real-xsvc-arnrule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        State="ENABLED",
        Tags=[{"Key": _TAG, "Value": CHECK}],
    )["RuleArn"]

    def drop_rule() -> None:
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
            "ResourceNotFoundException",
        )()
        _teardown(
            lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
        )()

    ctx.on_cleanup(drop_rule)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": qarn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": qarn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets reported failures: {put['FailedEntries']!r}"
    return url


def _gateway_role(ctx, iam, bus_arns: list[str]) -> str:
    """A role API Gateway assumes, allowed events:PutEvents on the given buses only."""
    name = ctx.unique_name("sim2real-xsvc-arnrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": _TAG, "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-events"), "NoSuchEntity"
        )()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arns}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="put-events", PolicyDocument=json.dumps(allow))
    return arn


def _post_once_served(ctx, url: str, payload) -> dict:
    """POST until the route answers 200; earlier answers are the stage deploying or the role
    propagating, neither of which reaches EventBridge. Bounded at 10 attempts with backoff."""
    last: object = None
    pause = 1.0
    for _ in range(10):
        try:
            resp = requests.post(
                url,
                data=json.dumps(payload),
                headers={"Content-Type": "application/json"},
                verify=ctx.http_verify,
                timeout=20,
            )
        except requests.ConnectionError as exc:
            last = f"connection error: {exc}"
        else:
            if resp.status_code == 200:
                return resp.json()
            last = (resp.status_code, resp.text[:300])
        left = ctx.time_left()
        if left is not None and left < pause + 30:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"POST {url} never answered 200; last answer {last!r}")


def _receive(sqs, url: str) -> list[dict]:
    """Receive and delete what is visible on ``url``; return the envelopes."""
    out = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
        "Messages", []
    ):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        out.append(json.loads(msg["Body"]))
    return out


def _await_id(ctx, sqs, url: str, event_id: str, budget_s: float = 90.0) -> tuple[float, list]:
    """``(seconds, envelopes)`` until ``event_id`` arrives on ``url``; raises on timeout."""
    start = time.monotonic()
    left = ctx.time_left()
    deadline = start + (budget_s if left is None else min(budget_s, left - 40))
    seen: list[dict] = []
    while True:
        seen.extend(_receive(sqs, url))
        if any(e.get("id") == event_id for e in seen):
            return time.monotonic() - start, seen
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"event {event_id!r} never reached its bus's queue; got {[e.get('id') for e in seen]!r}"
            )


def _post_event(ctx, url: str, ref: str) -> str:
    answer = _post_once_served(ctx, url, {"ref": ref, "delta": -3})
    entries = answer.get("Entries") or []
    assert answer.get("FailedEntryCount") == 0 and len(entries) == 1, (
        f"PutEvents through {url} must put one entry with no failure, got {answer!r}"
    )
    return entries[0]["EventId"]


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An EventBridge-PutEvents integration whose EventBusName is a bus ARN puts the event on that
    bus and no other: a twin route naming a second bus's ARN delivers only to the second bus.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-aws-services.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    bus_a, bus_a_arn = _make_bus(ctx, events, "a")
    bus_b, bus_b_arn = _make_bus(ctx, events, "b")
    queue_a = _queue_behind_rule(ctx, events, sqs, bus_a)
    queue_b = _queue_behind_rule(ctx, events, sqs, bus_b)
    role_arn = _gateway_role(ctx, iam, [bus_a_arn, bus_b_arn])

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-arnapi-"), ProtocolType="HTTP", Tags={_TAG: CHECK}
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    for path, bus_arn in (("/to-a", bus_a_arn), ("/to-b", bus_b_arn)):
        params = {
            "Source": _SOURCE,
            "DetailType": _DETAIL_TYPE,
            "Detail": "$request.body",
            "EventBusName": bus_arn,
        }
        integration_id = agw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationSubtype="EventBridge-PutEvents",
            PayloadFormatVersion="1.0",
            CredentialsArn=role_arn,
            RequestParameters=params,
        )["IntegrationId"]
        stored = agw.get_integration(ApiId=api_id, IntegrationId=integration_id)
        assert stored["RequestParameters"].get("EventBusName") == bus_arn, (
            f"GetIntegration must keep EventBusName as the bus ARN it was given; for {path} "
            f"it returned a value of length {len(str(stored['RequestParameters'].get('EventBusName')))}"
        )
        agw.create_route(
            ApiId=api_id, RouteKey=f"POST {path}", Target=f"integrations/{integration_id}"
        )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)

    base = ctx.stage_url(api["ApiEndpoint"], "$default")
    marker = ctx.unique_name("sku-")
    id_a = _post_event(ctx, f"{base}/to-a", f"{marker}-a")
    latency_a, seen_a = _await_id(ctx, sqs, queue_a, id_a)
    id_b = _post_event(ctx, f"{base}/to-b", f"{marker}-b")
    latency_b, seen_b = _await_id(ctx, sqs, queue_b, id_b)

    env_a = next(e for e in seen_a if e.get("id") == id_a)
    assert env_a.get("detail") == {"ref": f"{marker}-a", "delta": -3}, (
        f"bus A's event must carry the request body as detail, got {env_a.get('detail')!r}"
    )
    assert env_a.get("source") == _SOURCE and env_a.get("detail-type") == _DETAIL_TYPE, (
        f"bus A's event must carry the static Source and DetailType, got "
        f"{(env_a.get('source'), env_a.get('detail-type'))!r}"
    )

    # Both deliveries have landed; hold each queue open for the slower one's latency, three times
    # over, so an event put on both buses would show up on the wrong queue too.
    window = max(10.0, 3 * max(latency_a, latency_b))
    end = time.monotonic() + window
    while time.monotonic() < end:
        seen_a.extend(_receive(sqs, queue_a))
        seen_b.extend(_receive(sqs, queue_b))
    ids_a = [e.get("id") for e in seen_a]
    ids_b = [e.get("id") for e in seen_b]
    assert ids_a == [id_a], (
        f"bus A's queue must hold only the event put through the route naming bus A's ARN; "
        f"route-A event {id_a!r}, route-B event {id_b!r}, queue A received {ids_a!r}"
    )
    assert ids_b == [id_b], (
        f"bus B's queue must hold only the event put through the route naming bus B's ARN; "
        f"route-A event {id_a!r}, route-B event {id_b!r}, queue B received {ids_b!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
