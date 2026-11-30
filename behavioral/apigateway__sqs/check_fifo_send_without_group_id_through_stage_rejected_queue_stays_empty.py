"""fifo-send-without-group-id-through-stage-rejected-queue-stays-empty."""
from __future__ import annotations

import hashlib
import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-send-without-group-id-through-stage-rejected-queue-stays-empty"
GROUP = "service-integration"
SERVICES = ["apigateway", "sqs"]

_STAGE = "ingest"

_GATEWAY_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

# The group id comes from an optional query string; without it the form carries no MessageGroupId.
_FORM = (
    "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
    "#if($input.params('group') != '')"
    "&MessageGroupId=$util.urlEncode($input.params('group'))#end"
)


# Error types a service answers while a newly created role's credentials or grant propagate.
_SETTLING = ("AccessDenied", "UnrecognizedClientException", "InvalidClientTokenId")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises on the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _post(ctx, url: str, text: str):
    """A text POST signed for execute-api with the caller's own keys: (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    headers = {"Content-Type": "text/plain"}
    req = AWSRequest(method="POST", url=url, data=text, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=text, headers=dict(req.headers.items()), timeout=30,
                         verify=ctx.http_verify)
    return resp.status_code, resp.text


def _send(ctx, url: str, text: str, *, startup: bool = False):
    """POST through the stage, waiting out propagation of the new stage and the integration role:
    until both settle the host may not resolve yet, and a call can answer 403/404 (stage), 500
    (role not assumable) or a refusal of the role's credentials or grant."""
    status, body = None, ""
    for attempt in range(10):
        try:
            status, body = _post(ctx, url, text)
        except requests.exceptions.ConnectionError as exc:
            if not startup:
                raise
            status, body = None, f"connection failed: {exc}"
        settling = (status is None or status == 500 or any(t in body for t in _SETTLING)
                    or (startup and status in (403, 404)))
        if not settling:
            return status, body
        time.sleep(min(2 ** attempt, 30))
    return status, body


def _sent_md5(body: str) -> str:
    """The body digest SendMessage reported, read from the response passed through the stage."""
    return json.loads(body)["SendMessageResponse"]["SendMessageResult"]["MD5OfMessageBody"]


def _drain(sqs, url: str) -> list:
    """Receive what is visible now, delete it, and return (body, group id) pairs."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                              MessageSystemAttributeNames=["MessageGroupId"]).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [(m["Body"], m["Attributes"]["MessageGroupId"]) for m in got]


def _first_delivery(sqs, url: str):
    """(seconds until the first message arrives, what arrived): the positive control's latency."""
    start = time.monotonic()
    while True:
        got = _drain(sqs, url)
        if got:
            return time.monotonic() - start, got
        if time.monotonic() - start > 90:
            raise AssertionError("the grouped send was accepted but nothing arrived within 90s")
        time.sleep(1)


def _held_absent(sqs, url: str, latency_s: float) -> list:
    """Everything that arrives over max(10 s, 3 x the positive's latency)."""
    deadline = time.monotonic() + max(10.0, 3 * latency_s)
    seen: list = []
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, url))
        time.sleep(1)
    return seen


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage sending to a FIFO queue through SendMessage passes SQS's refusal of a form with no
    MessageGroupId back as 400 MissingParameter, and nothing is enqueued; the same body with a group
    id is delivered."""
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    ag = ctx.client("apigateway")

    queue = ctx.unique_name("sim2real-xsvc-fifo-")[:70] + ".fifo"
    queue_url = sqs.create_queue(
        QueueName=queue,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-sqssend-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_GATEWAY_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="send-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-only"),
                             "NoSuchEntity"))

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-fifo-"), description="sim2real fifo send",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = ag.create_resource(restApiId=api_id, parentId=root, pathPart="events")["id"]
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.querystring.group": False})
    ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", credentials=role_arn,
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue}",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'",
            "integration.request.header.Accept": "'application/json'",
        },
        requestTemplates={"text/plain": _FORM}, passthroughBehavior="NEVER",
    )
    for code in ("200", "400"):
        ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                               statusCode=code)
    ag.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                                statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                                statusCode="400", selectionPattern="400")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/events"

    status, body = _send(ctx, f"{url}?group=g1", "alpha", startup=True)
    assert status == 200, f"the grouped send answered {status}: {body[:300]!r}"
    assert _sent_md5(body) == hashlib.md5(b"alpha").hexdigest(), f"the 200 carried {body[:300]!r}"
    latency, got = _first_delivery(sqs, queue_url)
    assert got == [("alpha", "g1")], f"the grouped send delivered {got!r}"

    status, body = _send(ctx, url, "beta")
    assert status == 400, f"the send with no group id answered {status}: {body[:300]!r}"
    err = json.loads(body)["Error"]
    assert (err["Code"], err["Message"]) == (
        "MissingParameter", "The request must contain the parameter MessageGroupId.",
    ), f"the refusal carried {err!r}"
    seen = _held_absent(sqs, queue_url, latency)
    assert seen == [], f"the refused send still enqueued {seen!r}"
    depth = sqs.get_queue_attributes(
        QueueUrl=queue_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0",
                     "ApproximateNumberOfMessagesNotVisible": "0"}, f"queue depth reads {depth!r}"

    status, body = _send(ctx, f"{url}?group=g2", "beta")
    assert status == 200, f"the refused body sent with a group id answered {status}: {body[:300]!r}"
    assert _sent_md5(body) == hashlib.md5(b"beta").hexdigest(), f"the 200 carried {body[:300]!r}"
    _, got = _first_delivery(sqs, queue_url)
    assert got == [("beta", "g2")], f"the restored send delivered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
