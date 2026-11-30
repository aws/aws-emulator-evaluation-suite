"""putevents-payload-format-version-2-rejected."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "putevents-payload-format-version-2-rejected"
GROUP = "first-class-integrations"
SERVICES = ["apigatewayv2", "events", "sqs"]

_TAG = "sim2real"
_SOURCE = "com.example.shipping"
_DETAIL_TYPE = "ParcelDispatched"
_EXPECTED_MESSAGE = "Operation: EventBridge-PutEvents is not supported."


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _make_bus(ctx, events) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-pfvbus-")
    arn = events.create_event_bus(Name=name, Tags=[{"Key": _TAG, "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException")
    )
    return name, arn


def _queue_behind_rule(ctx, events, sqs, bus: str) -> str:
    """A queue receiving every event of ``_SOURCE`` on ``bus``; returns the queue URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-pfvq-"), tags={_TAG: CHECK})[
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
    rule = ctx.unique_name("sim2real-xsvc-pfvrule-")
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


def _gateway_role(ctx, iam, bus_arn: str) -> str:
    """A role API Gateway assumes, allowed events:PutEvents on ``bus_arn`` only."""
    name = ctx.unique_name("sim2real-xsvc-pfvrole-")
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


def _integration_ids(agw, api_id: str) -> list[str]:
    ids = []
    token = None
    while True:
        page = agw.get_integrations(ApiId=api_id, **({"NextToken": token} if token else {}))
        ids.extend(i["IntegrationId"] for i in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return ids


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An EventBridge-PutEvents integration is refused with PayloadFormatVersion 2.0 and creates
    nothing; its legal neighbour 1.0 is created and puts the request's event on the bus.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-aws-services-reference.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    bus, bus_arn = _make_bus(ctx, events)
    queue = _queue_behind_rule(ctx, events, sqs, bus)
    role_arn = _gateway_role(ctx, iam, bus_arn)

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-pfvapi-"), ProtocolType="HTTP", Tags={_TAG: CHECK}
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    def create(version: str):
        return agw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationSubtype="EventBridge-PutEvents",
            PayloadFormatVersion=version,
            CredentialsArn=role_arn,
            RequestParameters={
                "Source": _SOURCE,
                "DetailType": _DETAIL_TYPE,
                "Detail": "$request.body",
                "EventBusName": bus,
            },
        )

    got = _refusal(lambda: create("2.0"))
    assert got == ("BadRequestException", _EXPECTED_MESSAGE), (
        f"PayloadFormatVersion 2.0 on an EventBridge-PutEvents integration must be refused with "
        f"{('BadRequestException', _EXPECTED_MESSAGE)!r}, got {got!r}"
    )
    assert _integration_ids(agw, api_id) == [], (
        f"the refused CreateIntegration must create nothing, got {_integration_ids(agw, api_id)!r}"
    )

    accepted = create("1.0")
    assert accepted.get("PayloadFormatVersion") == "1.0", (
        f"the accepted integration must report PayloadFormatVersion 1.0, got "
        f"{accepted.get('PayloadFormatVersion')!r}"
    )
    control_id = accepted["IntegrationId"]
    assert _integration_ids(agw, api_id) == [control_id], (
        f"the API must hold exactly the accepted integration, got {_integration_ids(agw, api_id)!r}"
    )
    agw.create_route(ApiId=api_id, RouteKey="POST /parcels", Target=f"integrations/{control_id}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)

    body = {"parcel": ctx.unique_name("p-"), "weightGrams": 750}
    answer = _post_once_served(ctx, f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/parcels", body)
    entries = answer.get("Entries") or []
    assert answer.get("FailedEntryCount") == 0 and len(entries) == 1, (
        f"the 1.0 integration must put one entry with no failure, got {answer!r}"
    )
    event_id = entries[0]["EventId"]

    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else min(90.0, left - 20))
    seen = []
    while not any(e.get("id") == event_id for e in seen):
        assert time.monotonic() < deadline, (
            f"event {event_id!r} never reached the rule's queue; got {[e.get('id') for e in seen]!r}"
        )
        for msg in sqs.receive_message(
            QueueUrl=queue, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            sqs.delete_message(QueueUrl=queue, ReceiptHandle=msg["ReceiptHandle"])
            seen.append(json.loads(msg["Body"]))
    envelope = next(e for e in seen if e.get("id") == event_id)
    assert envelope.get("detail") == body, (
        f"the delivered event's detail must be the request body {body!r}, got "
        f"{envelope.get('detail')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
