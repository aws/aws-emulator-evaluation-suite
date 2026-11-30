"""body-validator-refuses-invalid-order-before-sqs-send-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-validator-refuses-invalid-order-before-sqs-send-rejected"
GROUP = "request-validation"
SERVICES = ["apigateway", "sqs"]

_STAGE = "v1"
_ORDER_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["sku"],
    "properties": {"sku": {"type": "string", "minLength": 1}},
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


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off on a throttle, at most six tries."""
    for attempt in range(6):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _drop_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _signed_post(ctx, creds, url: str, payload: str):
    """POST ``payload`` to the stage, SigV4-signed for execute-api with the caller's session."""
    headers = {"Content-Type": "application/json"}
    req = AWSRequest(method="POST", url=url, data=payload.encode(), headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return requests.post(
        url, data=payload.encode(), headers=dict(req.headers), verify=ctx.http_verify, timeout=30
    )


def _accepted(ctx, creds, url: str, payload: str):
    """The first 200 for ``payload``. A fresh stage, and an integration role IAM is still
    propagating (answered 500 before SQS is called, or 502 when SQS refuses), need retries.
    """
    last = None
    for attempt in range(8):
        try:
            resp = _signed_post(ctx, creds, url, payload)
            if resp.status_code == 200:
                return resp
            if resp.status_code not in (403, 500, 502):
                break
            last = (resp.status_code, resp.text[:200])
        except requests.ConnectionError as exc:
            last = f"connection error: {exc!r}"[:200]
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"the valid order never reached 200 through the stage; last: {last!r}")


def _drain(sqs, url: str) -> list[str]:
    out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for m in out.get("Messages", []):
        bodies.append(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A body the method's model refuses is answered 400 by the request validator, and the SQS
    integration never runs for it: only the valid orders sent around it reach the queue.
    """
    apigw = ctx.client("apigateway")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    queue = ctx.unique_name("sim2real-xsvc-ordq-")
    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{queue}"

    role = ctx.unique_name("sim2real-xsvc-ordr-")[:64]
    policy = "send-to-order-queue"
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )
    role_arn = f"arn:aws:iam::{ctx.account}:role/{role}"

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-orders-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="orders")["id"]
    apigw.create_model(
        restApiId=api_id, name="Order", contentType="application/json",
        schema=json.dumps(_ORDER_SCHEMA),
    )
    validator = apigw.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True,
        validateRequestParameters=False,
    )["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM",
        requestValidatorId=validator, requestModels={"application/json": "Order"},
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue}",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"
        },
        requestTemplates={
            "application/json": "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
        },
    )
    for status in ("200", "502"):
        apigw.put_method_response(
            restApiId=api_id, resourceId=res, httpMethod="POST", statusCode=status
        )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": '{"queued": true}'},
    )
    # A refused SendMessage (the role not yet usable) is mapped to 502 rather than a silent 200.
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="502",
        selectionPattern="4\\d{2}",
        responseTemplates={"application/json": '{"queued": false}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.rest_api_url(api_id, _STAGE)}/orders"

    c = sts.get_session_token(DurationSeconds=900)["Credentials"]
    creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])

    # fixed-wait: IAM exposes no condition for the integration role becoming assumable.
    time.sleep(10)
    first_body = json.dumps({"sku": "control-one", "qty": 1})
    started = time.monotonic()
    ok = _accepted(ctx, creds, url, first_body)
    assert ok.json() == {"queued": True}, f"control reply body was {ok.text[:200]!r}"
    got: list[str] = []
    deadline = time.monotonic() + 90
    while first_body not in got and time.monotonic() < deadline:
        got.extend(_drain(sqs, queue_url))
    latency = time.monotonic() - started
    assert got == [first_body], f"the queue held {got!r} after the control order, not that order"

    refused = _signed_post(ctx, creds, url, json.dumps({"qty": 2}))
    assert refused.status_code == 400, (
        f"an order without sku got {refused.status_code}: {refused.text[:200]!r}"
    )
    assert refused.json() == {"message": "Invalid request body"}, (
        f"validator refusal body was {refused.text[:200]!r}"
    )
    assert refused.headers.get("x-amzn-ErrorType") == "BadRequestException", (
        f"x-amzn-ErrorType was {refused.headers.get('x-amzn-ErrorType')!r}"
    )

    empty_sku = _signed_post(ctx, creds, url, json.dumps({"sku": "", "qty": 3}))
    assert (empty_sku.status_code, empty_sku.text) == (400, '{"message": "Invalid request body"}'), (
        f"an empty sku, below minLength 1, got {empty_sku.status_code}: {empty_sku.text[:200]!r}"
    )

    second_body = json.dumps({"sku": "control-two", "qty": 4})
    second = _accepted(ctx, creds, url, second_body)
    assert second.json() == {"queued": True}, f"second valid order reply was {second.text[:200]!r}"

    # Hold the queue for a window sized from the control's own trip, so a late refused order shows.
    seen: list[str] = []
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen.extend(_drain(sqs, queue_url))
    assert seen == [second_body], (
        f"after two refused orders and one valid one the queue delivered {seen!r}, "
        f"expected only the valid order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
