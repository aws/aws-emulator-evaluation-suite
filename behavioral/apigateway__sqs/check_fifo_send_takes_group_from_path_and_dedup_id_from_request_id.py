"""fifo-send-takes-group-from-path-and-dedup-id-from-request-id."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-send-takes-group-from-path-and-dedup-id-from-request-id"
GROUP = "fifo-integration"
SERVICES = ["apigateway", "sqs"]

_STAGE = "live"
_SEND_TEMPLATE = (
    "Action=SendMessage"
    "&MessageBody=$util.urlEncode($input.body)"
    "&MessageGroupId=$util.urlEncode($input.params('lane'))"
    "&MessageDeduplicationId=$context.requestId"
)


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


def _remove_api(apigw, api_id: str) -> None:
    """Deletes the REST API, backing off on the per-account DeleteRestApi throttle (six tries)."""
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


def _remove_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _post(ctx, creds, url: str, body: str):
    req = AWSRequest(
        method="POST", url=url, data=body.encode(), headers={"Content-Type": "application/json"}
    )
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return requests.post(
        url, data=body.encode(), headers=dict(req.headers), verify=ctx.http_verify, timeout=30
    )


def _send(ctx, creds, url: str, body: str):
    """The first 200 for ``body``. A fresh stage, and an integration role IAM is still
    propagating (answered 500 before SQS is called, or 502 when SQS refuses), need retries.
    """
    last = None
    for attempt in range(8):
        try:
            resp = _post(ctx, creds, url, body)
            if resp.status_code == 200:
                return resp
            if resp.status_code not in (403, 500, 502):
                break
            last = (resp.status_code, resp.text[:200])
        except requests.ConnectionError as exc:
            last = f"connection error: {exc!r}"[:200]
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"the stage never answered 200 for {body!r}; last: {last!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A signed POST to /lanes/{lane} lands on the FIFO queue with the path segment as its message
    group and the gateway request id as its deduplication id, and the group keeps send order.
    """
    apigw = ctx.client("apigateway")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    queue = ctx.unique_name("sim2real-xsvc-lanes-") + ".fifo"
    queue_url = sqs.create_queue(
        QueueName=queue, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{queue}"

    role = ctx.unique_name("sim2real-xsvc-lnr-")[:64]
    policy = "fifo-send"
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
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-lanes-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    lanes = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="lanes")["id"]
    lane = apigw.create_resource(restApiId=api_id, parentId=lanes, pathPart="{lane}")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=lane, httpMethod="POST", authorizationType="AWS_IAM",
        requestParameters={"method.request.path.lane": True},
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=lane, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue}",
        credentials=f"arn:aws:iam::{ctx.account}:role/{role}",
        passthroughBehavior="NEVER",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"
        },
        requestTemplates={"application/json": _SEND_TEMPLATE},
    )
    for status in ("200", "502"):
        apigw.put_method_response(
            restApiId=api_id, resourceId=lane, httpMethod="POST", statusCode=status
        )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=lane, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": '{"requestId": "$context.requestId"}'},
    )
    # A SendMessage the role cannot make yet is mapped to 502 instead of the default 200.
    apigw.put_integration_response(
        restApiId=api_id, resourceId=lane, httpMethod="POST", statusCode="502",
        selectionPattern="4\\d{2}",
        responseTemplates={"application/json": '{"requestId": "$context.requestId"}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    lane_name = "lane-north"
    url = f"{ctx.rest_api_url(api_id, _STAGE)}/lanes/{lane_name}"

    c = sts.get_session_token(DurationSeconds=900)["Credentials"]
    creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])

    bodies = [json.dumps({"step": n, "note": f"step {n} of three"}) for n in (1, 2, 3)]
    # fixed-wait: IAM exposes no condition for the integration role becoming assumable.
    time.sleep(10)
    request_ids = [_send(ctx, creds, url, body).json()["requestId"] for body in bodies]
    assert len(set(request_ids)) == 3 and all(request_ids), (
        f"the three requests did not carry three distinct request ids: {request_ids!r}"
    )

    received = []
    deadline = time.monotonic() + 90
    while len(received) < 3 and time.monotonic() < deadline:
        out = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageGroupId", "MessageDeduplicationId"],
        )
        for m in out.get("Messages", []):
            received.append(m)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    assert [m["Body"] for m in received] == bodies, (
        f"the group delivered {[m['Body'] for m in received]!r}, expected send order {bodies!r}"
    )
    groups = [m["Attributes"]["MessageGroupId"] for m in received]
    assert groups == [lane_name] * 3, f"message groups were {groups!r}, expected the path segment"
    dedup = [m["Attributes"]["MessageDeduplicationId"] for m in received]
    assert dedup == request_ids, (
        f"deduplication ids {dedup!r} do not match the request ids the stage returned "
        f"{request_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
