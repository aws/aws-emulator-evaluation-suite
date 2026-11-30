"""request-body-validator-rejects-before-sqs-send."""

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

CHECK = "request-body-validator-rejects-before-sqs-send"
GROUP = "request-validation"
SERVICES = ["apigateway", "sqs"]

_TAGS = {"sim2real": "apigw-validator-sqs"}
_ORDER_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["sku", "qty"],
    "properties": {"sku": {"type": "string"}, "qty": {"type": "integer", "minimum": 1}},
}


def _safe(undo, *gone_codes):
    def _do():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _do


def _context_for(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(ctx, url, raw_body):
    """(status, text) of one SigV4-signed JSON POST carrying ``raw_body`` as given."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    data = raw_body.encode()
    signed = AWSRequest(method="POST", url=url, data=data, headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data, method="POST", headers=dict(signed.headers))
    # A new API's host can fail to resolve at first; such a request reaches nothing.
    for attempt in range(8):
        try:
            with urllib.request.urlopen(req, timeout=30, context=_context_for(ctx.http_verify)) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace")
        except urllib.error.URLError as exc:
            reason = exc.reason
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    return None, f"transport error: {reason}"


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A body validator refuses orders missing qty or with qty below 1 with 400 Invalid request body
    before the SQS integration runs, so only the valid order reaches the queue.
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigateway")

    queue_name = ctx.unique_name("sim2real-xsvc-valid-q-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(
        _safe(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-valid-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "apigateway.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()],
    )["Role"]["Arn"]

    def _drop_role():
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_safe(_drop_role, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="send-orders",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
            }
        ),
    )

    api_id = agw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-valid-api-"),
        description="sim2real body validation ahead of SQS",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAGS,
    )["id"]
    ctx.on_cleanup(_safe(lambda: agw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(x["id"] for x in agw.get_resources(restApiId=api_id)["items"] if x["path"] == "/")
    orders = agw.create_resource(restApiId=api_id, parentId=root, pathPart="orders")["id"]
    agw.create_model(
        restApiId=api_id,
        name="Order",
        contentType="application/json",
        schema=json.dumps(_ORDER_SCHEMA),
    )
    validator = agw.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True, validateRequestParameters=False
    )["id"]
    agw.put_method(
        restApiId=api_id,
        resourceId=orders,
        httpMethod="POST",
        authorizationType="AWS_IAM",
        requestValidatorId=validator,
        requestModels={"application/json": "Order"},
    )
    agw.put_integration(
        restApiId=api_id,
        resourceId=orders,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue_name}",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"
        },
        requestTemplates={
            "application/json": "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
        },
    )
    agw.put_method_response(restApiId=api_id, resourceId=orders, httpMethod="POST", statusCode="202")
    agw.put_method_response(restApiId=api_id, resourceId=orders, httpMethod="POST", statusCode="502")
    agw.put_integration_response(
        restApiId=api_id,
        resourceId=orders,
        httpMethod="POST",
        statusCode="202",
        selectionPattern="",
        responseTemplates={"application/json": '{"queued": true}'},
    )
    agw.put_integration_response(
        restApiId=api_id,
        resourceId=orders,
        httpMethod="POST",
        statusCode="502",
        selectionPattern=r"4\d{2}",
        responseTemplates={"application/json": '{"queued": false}'},
    )
    agw.create_deployment(restApiId=api_id, stageName="prod")
    url = f"{ctx.api_url(api_id, 'prod')}/orders"

    refused = {}
    for label, body in (("missing-qty", '{"sku": "A-100"}'), ("zero-qty", '{"sku": "A-100", "qty": 0}')):
        refused[label] = _send(ctx, url, body)
    expected_refusal = (400, {"message": "Invalid request body"})
    for label, (status, text) in refused.items():
        assert (status, json.loads(text)) == expected_refusal, (
            f"the {label} order must be refused by the validator, got {status}: {text[:300]!r}"
        )

    valid = '{"sku": "A-100", "qty": 2}'
    # The new role takes effect late: retry the valid order only through the gateway's own 500
    # and SQS refusing a role session that is not usable yet.
    deadline = time.monotonic() + 120.0
    pause = 2.0
    while True:
        status, text = _send(ctx, url, valid)
        if status not in (500, 502) or time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert (status, text) == (202, '{"queued": true}'), (
        f"the valid order must be queued, got {status}: {text[:300]!r}"
    )

    bodies = []
    for _ in range(6):
        got = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5, VisibilityTimeout=300
        ).get("Messages", [])
        bodies.extend(m["Body"] for m in got)
        if bodies and not got:
            break
    assert [json.loads(b) for b in bodies] == [{"sku": "A-100", "qty": 2}], (
        f"only the valid order may reach the queue, it holds {bodies!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
