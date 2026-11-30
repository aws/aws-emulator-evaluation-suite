"""request-validator-rejected-body-sends-nothing-to-the-queue."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-validator-rejected-body-sends-nothing-to-the-queue"
GROUP = "integrations"
SERVICES = ["apigateway", "sqs"]

_TAG = {"sim2real": "request-validator-sqs"}

#: The order shape the method accepts: a string sku and a quantity of at least one.
_ORDER_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["sku", "quantity"],
    "properties": {"sku": {"type": "string"}, "quantity": {"type": "integer", "minimum": 1}},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(probe, done, *, what: str, limit_s: float = 90.0, every_s: float = 3.0):
    """Call ``probe`` until ``done(result)``; raise naming ``what`` and the last result."""
    deadline = time.monotonic() + limit_s
    while True:
        result = probe()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {limit_s:.0f}s, last {result!r}")
        time.sleep(every_s)


def _signed_post(ctx, url: str, body: bytes) -> tuple[int | None, str]:
    """(status, text) of one SigV4-signed JSON POST; status None when nothing answered."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(
        method="POST", url=url, data=body, headers={"Content-Type": "application/json"}
    )
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    req = urllib.request.Request(url, data=body, method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=tls) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, f"no answer: {exc}"


def _drain(sqs, queue_url: str) -> list[str]:
    """Bodies of the messages one short receive returns, each deleted once read."""
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = []
    for msg in got.get("Messages", []):
        bodies.append(msg["Body"])
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST method whose validator checks the body against its model answers 400 for an order
    the model refuses and sends no SQS message, while a conforming order lands in the queue.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-request-validation.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigateway")

    queue_name = ctx.unique_name("sim2real-xsvc-rvq-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-rvrole-")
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
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    send_only = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="send", PolicyDocument=json.dumps(send_only)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="send"), "NoSuchEntity"
        )
    )

    api_id = agw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-rvapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = next(
        r["id"] for r in agw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    orders_id = agw.create_resource(restApiId=api_id, parentId=root_id, pathPart="orders")["id"]
    agw.create_model(
        restApiId=api_id,
        name="Order",
        contentType="application/json",
        schema=json.dumps(_ORDER_SCHEMA),
    )
    validator_id = agw.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True
    )["id"]
    agw.put_method(
        restApiId=api_id,
        resourceId=orders_id,
        httpMethod="POST",
        authorizationType="AWS_IAM",
        requestValidatorId=validator_id,
        requestModels={"application/json": "Order"},
    )
    agw.put_integration(
        restApiId=api_id,
        resourceId=orders_id,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue_name}",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"
        },
        requestTemplates={
            "application/json": "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
        },
        passthroughBehavior="NEVER",
    )
    agw.put_method_response(
        restApiId=api_id, resourceId=orders_id, httpMethod="POST", statusCode="200"
    )
    agw.put_integration_response(
        restApiId=api_id,
        resourceId=orders_id,
        httpMethod="POST",
        statusCode="200",
    )
    agw.create_deployment(restApiId=api_id, stageName="live")
    url = f"{ctx.api_url(api_id, 'live')}/orders"

    good = {"sku": ctx.unique_name("sku-"), "quantity": 2}
    _wait_for(
        lambda: _signed_post(ctx, url, json.dumps(good).encode()),
        # Every backend answer maps to 200, so a refusal while the role propagates has no id.
        lambda r: r[0] == 200 and "MessageId" in r[1],
        what="a conforming order answered with a queued message",
    )
    started = time.monotonic()
    delivered = _wait_for(
        lambda: _drain(sqs, queue_url), lambda b: bool(b), what="the conforming order queued"
    )
    latency = time.monotonic() - started
    assert [json.loads(b) for b in delivered] == [good], (
        f"the queue held {delivered!r}, expected exactly the posted order {good!r}"
    )

    bad = {"sku": ctx.unique_name("sku-"), "quantity": 0}
    status, text = _signed_post(ctx, url, json.dumps(bad).encode())
    assert (status, json.loads(text)) == (400, {"message": "Invalid request body"}), (
        f"an order with quantity 0 answered {status!r}: {text[:300]!r}"
    )

    # Hold absence well past the time the conforming order took to arrive.
    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    leaked: list[str] = []
    while time.monotonic() < deadline:
        leaked.extend(_drain(sqs, queue_url))
    assert leaked == [], f"the refused order reached the queue: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
