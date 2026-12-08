"""putevents-integration-maps-a-failed-entry-into-the-method-response."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "putevents-integration-maps-a-failed-entry-into-the-method-response"
GROUP = "aws-integrations"
SERVICES = ["apigateway", "events", "sqs"]

_SOURCE = "sim2real.putevents"
_DETAIL_TYPE = "probe"
# Detail is taken verbatim from the request body's "detail" member, so a JSON string there
# is a detail that is not a JSON object.
_REQUEST = (
    '{"Entries": [{"Source": "%s", "DetailType": "%s", "EventBusName": "%s",'
    ' "Detail": "$util.escapeJavaScript($input.json(\'$.detail\'))"}]}'
)
_RESPONSE = (
    '{"failed": $input.path(\'$.FailedEntryCount\'),'
    ' "code": "$input.path(\'$.Entries[0].ErrorCode\')",'
    ' "message": "$input.path(\'$.Entries[0].ErrorMessage\')",'
    ' "hasId": #if($input.path(\'$.Entries[0].EventId\') != "")true#{else}false#end}'
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off a bounded number of times."""
    for attempt in range(7):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 6:
                raise
            time.sleep(2 * 2**attempt)


def _receive(sqs, url: str) -> list[dict]:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
        "Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


def _latency(observe, *, budget_s: float = 120.0, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the delivered event did not arrive in {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _parsed(text: str) -> dict:
    """The mapped body as a dict; a body that is not the mapped JSON reads as empty."""
    try:
        doc = json.loads(text)
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def _post(url: str, body: dict, verify) -> tuple[int, str]:
    resp = requests.post(url, json=body, timeout=20, verify=verify)
    return resp.status_code, resp.text


def _role(ctx, iam, bus_arn: str) -> str:
    name = ctx.unique_name("sim2real-behav-putevents-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="put-events",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-events"),
                             "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REST method proxying PutEvents answers 200 with FailedEntryCount 1 and the entry's
    MalformedDetail error when the detail is not an object, and that event never reaches the queue.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-request-basic-setup.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    bus = ctx.unique_name("sim2real-behav-putevents-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    queue = ctx.unique_name("sim2real-behav-putevents-")
    q_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=q_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    rule = ctx.unique_name("sim2real-behav-putevents-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=q_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": q_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "queue", "Arn": q_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["queue"]),
        "ResourceNotFoundException"))
    role_arn = _role(ctx, iam, bus_arn)

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-putevents-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    common = {"restApiId": api_id, "resourceId": root, "httpMethod": "POST"}
    ag.put_method(authorizationType="NONE", **common)
    for attempt in range(10):  # the new role may not be assumable by API Gateway yet
        try:
            ag.put_integration(
                type="AWS", integrationHttpMethod="POST",
                uri=f"arn:aws:apigateway:{ctx.region}:events:action/PutEvents",
                credentials=role_arn, passthroughBehavior="NEVER",
                requestParameters={
                    "integration.request.header.X-Amz-Target": "'AWSEvents.PutEvents'",
                    "integration.request.header.Content-Type": "'application/x-amz-json-1.1'",
                },
                requestTemplates={"application/json": _REQUEST % (_SOURCE, _DETAIL_TYPE, bus)},
                **common,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 10))
    ag.put_method_response(statusCode="200", **common)
    ag.put_integration_response(statusCode="200", selectionPattern="",
                                responseTemplates={"application/json": _RESPONSE}, **common)
    ag.create_deployment(restApiId=api_id, stageName="events")
    url = ctx.rest_api_url(api_id, "events")

    good = {"detail": {"order": ctx.unique_name("ok-")}}
    deadline = time.monotonic() + 150
    while True:  # a new stage and a new role grant answer 403 or 500 for a while
        try:
            status, text = _post(url, good, ctx.http_verify)
        except requests.ConnectionError as exc:
            status, text = None, repr(exc)
        if status == 200 and _parsed(text).get("failed") == 0:
            break
        assert time.monotonic() < deadline, f"the accepted event never got 200; last {status} {text!r}"
        time.sleep(2.0)
    assert json.loads(text) == {"failed": 0, "code": "", "message": "", "hasId": True}, (
        f"the accepted entry mapped to {text!r}"
    )
    latency, delivered = _latency(lambda: _receive(sqs, q_url))
    assert [e["detail"] for e in delivered] == [good["detail"]], (
        f"the queue received {delivered!r}, expected only the accepted detail"
    )

    bad = {"detail": "not-an-object"}
    status, text = _post(url, bad, ctx.http_verify)
    want = {"failed": 1, "code": "MalformedDetail", "message": "Detail is malformed.",
            "hasId": False}
    assert (status, json.loads(text)) == (200, want), (
        f"the malformed entry answered {status} {text!r}, expected 200 {want!r}"
    )
    seen = _absent_for(lambda: _receive(sqs, q_url), latency)
    assert seen == [], f"{len(seen)} event(s) arrived for the failed entry: {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
