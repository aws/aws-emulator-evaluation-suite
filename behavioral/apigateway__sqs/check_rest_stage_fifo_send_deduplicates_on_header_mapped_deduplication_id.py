"""rest-stage-fifo-send-deduplicates-on-header-mapped-deduplication-id."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-stage-fifo-send-deduplicates-on-header-mapped-deduplication-id"
GROUP = "data-format"
SERVICES = ["apigateway", "sqs"]

# The group and deduplication ids come from request headers; the client body is the message.
_SEND_TEMPLATE = (
    "Action=SendMessage"
    "&MessageBody=$util.urlEncode($input.body)"
    "&MessageGroupId=$util.urlEncode($input.params('x-order-group'))"
    "&MessageDeduplicationId=$util.urlEncode($input.params('x-order-token'))"
)


def _teardown(undo, *gone: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _signing_keys(ctx) -> tuple[str, str, str | None]:
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "no credentials were available to sign the stage request"
    return key, secret, env.get("AWS_SESSION_TOKEN")


def _post(ctx, url: str, body: str, headers: dict) -> tuple[int, str]:
    """POST ``body`` to the stage, SigV4-signed for execute-api; (status, response text)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    data = body.encode()
    signed = AWSRequest(method="POST", url=url, data=data,
                        headers={"Content-Type": "application/json", **headers})
    SigV4Auth(Credentials(*_signing_keys(ctx)), "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data, method="POST", headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _tls(ctx):
    import ssl

    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _first_send(ctx, url: str, body: str, headers: dict) -> tuple[int, str]:
    """The first POST, retried while the new role and deployment become usable (at most 10 tries)."""
    status, text = 0, ""
    for attempt in range(10):
        status, text = _post(ctx, url, body, headers)
        if status == 200:
            return status, text
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    return status, text


def _drain(sqs, queue_url: str, want: int, budget_s: float) -> list[dict]:
    """Receive and delete until ``want`` messages arrived, then one more long poll for extras."""
    got: list[dict] = []
    deadline = time.monotonic() + budget_s
    while len(got) < want and time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                     AttributeNames=["All"]).get("Messages", []):
            got.append(m)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    extra = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=3,
                                AttributeNames=["All"]).get("Messages", [])
    return got + extra


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REST stage mapping headers to a FIFO SendMessage's group and deduplication ids delivers a
    repeated token once: the queue holds the first body and the next token's, in send order.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-fifo-queue-message-identifiers.html
    """
    agw, sqs, iam = ctx.client("apigateway"), ctx.client("sqs"), ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-fifo-")
    queue_name = f"{base}.fifo"

    queue_url = sqs.create_queue(
        QueueName=queue_name, Attributes={"FifoQueue": "true"}, tags={"sim2real": base},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{queue_name}"

    role = iam.create_role(
        RoleName=base, Tags=[{"Key": "sim2real", "Value": base}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(RoleName=base, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=base, PolicyName="send"),
                             "NoSuchEntity"))

    api_id = agw.create_rest_api(
        name=base, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": base},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in agw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = agw.create_resource(restApiId=api_id, parentId=root, pathPart="orders")["id"]
    agw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM")
    agw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", credentials=role["Arn"],
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue_name}",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"},
        requestTemplates={"application/json": _SEND_TEMPLATE}, passthroughBehavior="NEVER",
    )
    agw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200")
    agw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                 statusCode="200", selectionPattern="")
    agw.create_deployment(restApiId=api_id, stageName="live")
    ctx.on_cleanup(_teardown(lambda: agw.delete_stage(restApiId=api_id, stageName="live"),
                             "NotFoundException"))
    url = f"{ctx.api_url(api_id, 'live')}/orders"

    group = {"x-order-group": "checkout"}
    status, text = _first_send(ctx, url, "order-alpha", {**group, "x-order-token": "tok-1"})
    assert status == 200, f"the first send through the stage answered {status}: {text[:300]!r}"
    first_id = json.loads(text)["SendMessageResponse"]["SendMessageResult"]["MessageId"]

    status, text = _post(ctx, url, "order-alpha-retry", {**group, "x-order-token": "tok-1"})
    assert status == 200, f"a send repeating the token answered {status}: {text[:300]!r}"
    status, text = _post(ctx, url, "order-beta", {**group, "x-order-token": "tok-2"})
    assert status == 200, f"a send with a new token answered {status}: {text[:300]!r}"

    left = ctx.time_left()
    seen = _drain(sqs, queue_url, 2, 60 if left is None else max(10.0, min(60, left - 60)))
    bodies = [m["Body"] for m in seen]
    # One message group: a delivered duplicate would sit between the two bodies.
    assert bodies == ["order-alpha", "order-beta"], (
        f"the queue delivered {bodies!r}, expected the first body and the new token's, once each"
    )
    attrs = [(m["Attributes"].get("MessageGroupId"), m["Attributes"].get("MessageDeduplicationId"))
             for m in seen]
    assert attrs == [("checkout", "tok-1"), ("checkout", "tok-2")], (
        f"delivered (group, deduplication id) pairs were {attrs!r}"
    )
    assert seen[0]["MessageId"] == first_id, (
        "the delivered first message is not the one the stage's first SendMessage answer named"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
