"""putevents-path-parameters-become-source-and-detail-type."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "putevents-path-parameters-become-source-and-detail-type"
GROUP = "first-class-integrations"
SERVICES = ["apigatewayv2", "events", "sqs"]

_TAG = "sim2real"
_SOURCE_DESK = "com.example.helpdesk"
_SOURCE_PORTAL = "com.example.portal"
_KIND_OPENED = "TicketOpened"
_KIND_CLOSED = "TicketClosed"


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


def _make_bus(ctx, events) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-pathbus-")
    arn = events.create_event_bus(Name=name, Tags=[{"Key": _TAG, "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException")
    )
    return name, arn


def _queue_behind_rule(ctx, events, sqs, bus: str, pattern: dict) -> str:
    """A queue receiving whatever ``pattern`` matches on ``bus``; returns the queue URL."""
    qname = ctx.unique_name("sim2real-xsvc-pathq-")
    url = sqs.create_queue(QueueName=qname, tags={_TAG: CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule = ctx.unique_name("sim2real-xsvc-pathrule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps(pattern),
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


def _gateway_role(ctx, iam, bus_arn: str) -> str:
    """A role API Gateway assumes, allowed events:PutEvents on ``bus_arn`` only."""
    name = ctx.unique_name("sim2real-xsvc-pathrole-")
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
        "Statement": [{"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="put-events", PolicyDocument=json.dumps(allow))
    return arn


def _post_json(ctx, url: str, payload) -> tuple[int, str]:
    resp = requests.post(
        url,
        data=json.dumps(payload),
        headers={"Content-Type": "application/json"},
        verify=ctx.http_verify,
        timeout=20,
    )
    return resp.status_code, resp.text


def _post_once_served(ctx, url: str, payload) -> dict:
    """POST until the route answers 200; earlier answers are the stage deploying or the role
    propagating, neither of which reaches EventBridge. Bounded at 10 attempts with backoff."""
    last: object = None
    pause = 1.0
    for _ in range(10):
        try:
            status, text = _post_json(ctx, url, payload)
        except requests.ConnectionError as exc:
            last = f"connection error: {exc}"
        else:
            if status == 200:
                return json.loads(text)
            last = (status, text[:300])
        left = ctx.time_left()
        if left is not None and left < pause + 30:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"POST {url} never answered 200; last answer {last!r}")


def _collect_until(ctx, sqs, url: str, wanted: set[str], budget_s: float = 90.0) -> dict:
    """Receive and delete envelopes from ``url`` until every id in ``wanted`` has arrived."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, left - 20))
    seen: dict[str, dict] = {}
    while True:
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            envelope = json.loads(msg["Body"])
            seen[envelope.get("id")] = envelope
        if wanted <= set(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"event ids {sorted(wanted - set(seen))!r} never reached the rule's queue; "
                f"received ids {sorted(map(str, seen))!r}"
            )


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """With Source and DetailType mapped from path parameters and Detail from the whole body, each
    request's event reaches the bus with the path's source and detail-type and the body as detail.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-aws-services.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    bus, bus_arn = _make_bus(ctx, events)
    queue = _queue_behind_rule(
        ctx, events, sqs, bus, {"source": [_SOURCE_DESK, _SOURCE_PORTAL]}
    )
    role_arn = _gateway_role(ctx, iam, bus_arn)

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-pathapi-"), ProtocolType="HTTP", Tags={_TAG: CHECK}
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    mapping = {
        "Source": "$request.path.source",
        "DetailType": "$request.path.detailType",
        "Detail": "$request.body",
        "EventBusName": bus,
    }
    integration = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="EventBridge-PutEvents",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters=mapping,
    )
    agw.create_route(
        ApiId=api_id,
        RouteKey="POST /{source}/{detailType}",
        Target=f"integrations/{integration['IntegrationId']}",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)

    base = ctx.stage_url(api["ApiEndpoint"], "$default")
    marker = ctx.unique_name("t-")
    opened_body = {"ticket": marker, "priority": 2, "tags": ["billing", "urgent"]}
    closed_body = {"ticket": marker, "resolution": "fixed"}

    sent: dict[str, tuple[str, str, dict]] = {}
    for source, kind, body in (
        (_SOURCE_DESK, _KIND_OPENED, opened_body),
        (_SOURCE_PORTAL, _KIND_CLOSED, closed_body),
    ):
        answer = _post_once_served(ctx, f"{base}/{source}/{kind}", body)
        assert answer.get("FailedEntryCount") == 0, (
            f"PutEvents answered through the route must report no failed entry, got {answer!r}"
        )
        entries = answer.get("Entries") or []
        assert len(entries) == 1 and entries[0].get("EventId"), (
            f"one request must put exactly one entry with an EventId, got {answer!r}"
        )
        sent[entries[0]["EventId"]] = (source, kind, body)

    assert len(sent) == 2, f"the two requests must yield two distinct EventIds, got {sorted(sent)!r}"
    delivered = _collect_until(ctx, sqs, queue, set(sent))
    for event_id, (source, kind, body) in sent.items():
        envelope = delivered[event_id]
        assert envelope.get("source") == source, (
            f"event {kind}: source must be the {{source}} path segment {source!r}, "
            f"got {envelope.get('source')!r}"
        )
        assert envelope.get("detail-type") == kind, (
            f"event {kind}: detail-type must be the {{detailType}} path segment {kind!r}, "
            f"got {envelope.get('detail-type')!r}"
        )
        assert envelope.get("detail") == body, (
            f"event {kind}: detail must be the whole request body {body!r}, "
            f"got {envelope.get('detail')!r}"
        )
        assert envelope.get("region") == ctx.region and envelope.get("account") == ctx.account, (
            f"event {kind}: envelope must name this account and region, got account shape "
            f"{len(str(envelope.get('account')))} digits, region {envelope.get('region')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
