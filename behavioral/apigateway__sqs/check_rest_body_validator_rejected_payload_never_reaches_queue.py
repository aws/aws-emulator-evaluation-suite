"""rest-body-validator-rejected-payload-never-reaches-queue."""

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

CHECK = "rest-body-validator-rejected-payload-never-reaches-queue"

GROUP = "integrations"

SERVICES = ["apigateway", "sqs"]

_STAGE = "prod"

_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["sku", "qty"],
    "properties": {"sku": {"type": "string"}, "qty": {"type": "integer", "minimum": 1}},
}


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST method with a body validator and a JSON-schema model refuses a payload missing a
    required property with 400 before the SQS integration runs, so the queue receives only the
    conforming payload sent after it.
    """
    sqs = ctx.client("sqs")
    apigw = ctx.client("apigateway")

    queue = ctx.unique_name("sim2real-xsvc-orders-")
    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    role_arn = _gateway_role(ctx, {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    })

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-ordersapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    apigw.create_model(restApiId=api_id, name="Order", contentType="application/json",
                       schema=json.dumps(_SCHEMA))
    validator = apigw.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True,
        validateRequestParameters=False,
    )["id"]
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    orders = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="orders")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=orders, httpMethod="POST", authorizationType="AWS_IAM",
        requestValidatorId=validator, requestModels={"application/json": "Order"},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=orders,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue}",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"
        },
        requestTemplates={
            "application/json": "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
        },
        passthroughBehavior="NEVER",
    )
    for code in ("200", "502"):
        apigw.put_method_response(restApiId=api_id, resourceId=orders, httpMethod="POST",
                                  statusCode=code)
    apigw.put_integration_response(
        restApiId=api_id, resourceId=orders, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": '{"queued": true}'},
    )
    # A refused SendMessage passes through as 502 rather than reading as queued.
    apigw.put_integration_response(
        restApiId=api_id, resourceId=orders, httpMethod="POST", statusCode="502",
        selectionPattern="4\\d{2}",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/orders"

    missing_qty = json.dumps({"sku": "KB-104"})
    status, text = _post_until_validated(ctx, url, missing_qty)
    assert (status, json.loads(text)) == (400, {"message": "Invalid request body"}), (
        f"a body missing qty answered {status}: {text[:300]!r}"
    )

    valid = json.dumps({"sku": "KB-104", "qty": 3})
    status, text = _post_until_queued(ctx, url, valid)
    assert (status, text) == (200, '{"queued": true}'), (
        f"a conforming body answered {status}: {text[:300]!r}"
    )

    # The refused POST was answered before the conforming one was sent, so once that one
    # arrives and the queue is drained, anything from the refused POST would already be here.
    bodies = _drain_until(sqs, queue_url, valid)
    assert bodies == [valid], f"the queue received {len(bodies)} message(s): {bodies!r}"
    left = sqs.get_queue_attributes(
        QueueUrl=queue_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert left["ApproximateNumberOfMessages"] == "0", f"queue attributes after the drain: {left!r}"


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _gateway_role(ctx, policy: dict) -> str:
    """A role API Gateway assumes for the integration, holding ``policy`` inline."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                  "NoSuchEntity")
    )
    return arn


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _signed_post(ctx, url: str, body: str) -> tuple[int, str]:
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=body.encode(),
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=body.encode(), method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def _post_until_validated(ctx, url: str, body: str) -> tuple[int, str]:
    """POST until the new deployment answers rather than the stage still propagating."""
    status, text = 0, ""
    for attempt in range(8):
        try:
            status, text = _signed_post(ctx, url, body)
        except urllib.error.URLError:
            status, text = 0, "connection not yet accepted"
        if status not in (0, 403, 404):
            return status, text
        time.sleep(min(3 * (attempt + 1), 15))
    return status, text


def _post_until_queued(ctx, url: str, body: str) -> tuple[int, str]:
    """POST until the integration role is usable: an unassumable role answers 500, and a policy
    not yet in effect makes SQS refuse, passed through as 502."""
    status, text = 0, ""
    for attempt in range(8):
        status, text = _signed_post(ctx, url, body)
        if status not in (500, 502):
            return status, text
        time.sleep(min(3 * (attempt + 1), 15))
    return status, text


def _drain_until(sqs, queue_url: str, wanted: str) -> list[str]:
    """Receive and delete until ``wanted`` has arrived and a further receive comes back empty."""
    bodies: list[str] = []
    for _ in range(15):
        msgs = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=5).get("Messages", [])
        for m in msgs:
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
        if wanted in bodies and not msgs:
            return bodies
    raise AssertionError(f"the conforming payload never settled in the queue; saw {bodies!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
