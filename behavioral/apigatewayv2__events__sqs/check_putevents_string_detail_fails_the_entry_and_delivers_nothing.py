"""putevents-string-detail-fails-the-entry-and-delivers-nothing."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "putevents-string-detail-fails-the-entry-and-delivers-nothing"
GROUP = "first-class-integrations"
SERVICES = ["apigatewayv2", "events", "sqs"]

_TAG = "sim2real"
_SOURCE = "com.example.payments"
_DETAIL_TYPE = "PaymentCaptured"
_EXPECTED_ANSWER = {
    "Entries": [{"ErrorCode": "MalformedDetail", "ErrorMessage": "Detail is malformed."}],
    "FailedEntryCount": 1,
}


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
    name = ctx.unique_name(f"sim2real-xsvc-strbus{label}-")
    arn = events.create_event_bus(Name=name, Tags=[{"Key": _TAG, "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException")
    )
    return name, arn


def _queue_behind_rule(ctx, events, sqs, bus: str) -> str:
    """A queue receiving every event of ``_SOURCE`` on ``bus``; returns the queue URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-strq-"), tags={_TAG: CHECK})[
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
    rule = ctx.unique_name("sim2real-xsvc-strrule-")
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
    name = ctx.unique_name("sim2real-xsvc-strrole-")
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
    answer = _post_once_served(ctx, url, {"detail": {"payment": ref, "cents": 1999}})
    entries = answer.get("Entries") or []
    assert answer.get("FailedEntryCount") == 0 and len(entries) == 1, (
        f"PutEvents through {url} must put one entry with no failure, got {answer!r}"
    )
    return entries[0]["EventId"]


@tags(
    "axis:negative-delivery",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A request whose mapped Detail is a JSON string rather than an object comes back as a failed
    PutEvents entry and puts no event on the bus, while object details on the same route deliver.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutEventsRequestEntry.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    bus, bus_arn = _make_bus(ctx, events, "")
    queue = _queue_behind_rule(ctx, events, sqs, bus)
    role_arn = _gateway_role(ctx, iam, [bus_arn])

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-strapi-"), ProtocolType="HTTP", Tags={_TAG: CHECK}
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="EventBridge-PutEvents",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters={
            "Source": _SOURCE,
            "DetailType": _DETAIL_TYPE,
            "Detail": "$request.body.detail",
            "EventBusName": bus,
        },
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="POST /payments", Target=f"integrations/{integration_id}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/payments"
    marker = ctx.unique_name("pay-")

    first_id = _post_event(ctx, url, f"{marker}-first")
    latency, seen = _await_id(ctx, sqs, queue, first_id)

    resp = requests.post(
        url,
        data=json.dumps({"detail": f"{marker}-plain"}),
        headers={"Content-Type": "application/json"},
        verify=ctx.http_verify,
        timeout=20,
    )
    assert resp.status_code == 200, (
        f"the PutEvents answer for a string Detail must pass through with status 200, got "
        f"{resp.status_code}: {resp.text[:300]!r}"
    )
    got = resp.json()
    assert got == _EXPECTED_ANSWER, (
        f"a string Detail must come back as one failed entry; expected {_EXPECTED_ANSWER!r}, "
        f"got {got!r}"
    )

    last_id = _post_event(ctx, url, f"{marker}-last")
    _, later = _await_id(ctx, sqs, queue, last_id)
    seen.extend(later)
    # The later object detail has landed; hold the queue for three times the measured latency so
    # an event made from the string detail would be seen too.
    end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < end:
        seen.extend(_receive(sqs, queue))
    details = sorted((e.get("detail") for e in seen), key=json.dumps)
    expected = sorted(
        ({"payment": f"{marker}-{n}", "cents": 1999} for n in ("first", "last")), key=json.dumps
    )
    assert details == expected, (
        f"only the two object details may reach the bus's queue, expected {expected!r}, "
        f"got {details!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
