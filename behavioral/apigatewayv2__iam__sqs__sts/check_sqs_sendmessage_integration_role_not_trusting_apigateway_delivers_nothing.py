"""sqs-sendmessage-integration-role-not-trusting-apigateway-delivers-nothing."""
from __future__ import annotations

import hashlib
import json
import time
import xml.etree.ElementTree as ET

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-sendmessage-integration-role-not-trusting-apigateway-delivers-nothing"
GROUP = "integration-trust"
SERVICES = ["apigatewayv2", "iam", "sqs", "sts"]

_TAG = {"sim2real": CHECK}
_TRUST_FUNCTIONS = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_TRUST_GATEWAY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _assume(sts, role_arn: str, session: str) -> Credentials:
    """Credentials of ``role_arn``, retried while its new trust policy propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return Credentials(got["AccessKeyId"], got["SecretAccessKey"], got["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _post(ctx, url: str, body: str, creds: Credentials) -> tuple[int, str]:
    """POST ``body`` to ``url`` SigV4-signed for execute-api with ``creds``."""
    signed = AWSRequest(method="POST", url=url, data=body.encode(),
                        headers={"Content-Type": "text/plain"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    resp = requests.post(url, data=body.encode(), headers=dict(signed.headers.items()),
                         timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _bodies(sqs, queue_url: str) -> list[tuple[str, str]]:
    """(body, message id) of each message received, deleted once read."""
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for msg in got.get("Messages", []):
        out.append((msg["Body"], msg["MessageId"]))
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _wait_for(sqs, queue_url: str, body: str, budget_s: float):
    """(seconds, {body: message id}) once ``body`` has been received."""
    start = time.monotonic()
    seen: dict[str, str] = {}
    while True:
        seen.update(_bodies(sqs, queue_url))
        if body in seen:
            return time.monotonic() - start, seen
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"message {body!r} never reached the queue; saw {sorted(seen)!r}")
        time.sleep(1)


def _send_result(text: str) -> dict[str, str]:
    """The SendMessageResult fields of the SQS answer the integration relays."""
    try:
        root = ET.fromstring(text)
        result = next(el for el in root if el.tag.endswith("SendMessageResult"))
    except (ET.ParseError, StopIteration):
        raise AssertionError(f"expected a SendMessageResponse, got {text[:300]!r}") from None
    return {el.tag.rsplit("}", 1)[-1]: el.text for el in result}


def _json_body(text: str):
    """The decoded JSON body, or a failure naming the raw text."""
    try:
        return json.loads(text)
    except ValueError:
        raise AssertionError(f"expected a JSON body, got {text[:300]!r}") from None


def _absent_for(observe, latency_s: float) -> list:
    window = max(10.0, 3.0 * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


def _role(ctx, iam, prefix: str, trust: str, statement: dict) -> str:
    """A tagged role with ``trust`` and one inline policy holding ``statement``."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="only", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    return arn


def _served(ctx, url: str, body: str, creds: Credentials) -> tuple[int, str]:
    """Retry a 403 while the caller's new invoke permission propagates; any other answer returns."""
    delay = 2.0
    for _ in range(10):
        status, text = _post(ctx, url, body, creds)
        if status != 403:
            return status, text
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    return status, text


def _served_once_trusted(ctx, url: str, body: str, creds: Credentials) -> tuple[int, str]:
    """Retry the 500 while the integration role's new trust policy propagates; at most 8 tries."""
    delay = 2.0
    for _ in range(8):
        status, text = _post(ctx, url, body, creds)
        if status != 500:
            return status, text
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    return status, text


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An SQS-SendMessage integration whose role may send but trusts only Lambda fails with a 500
    and queues nothing; once that role trusts API Gateway the same route relays the
    SendMessageResult of the message the queue then holds, as a twin route did from the start.
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sts = ctx.client("sts")
    apigw = ctx.client("apigatewayv2")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-trust-q-"),
                                 tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    allowed_role = _role(ctx, iam, "sim2real-xsvc-trust-send-", _TRUST_GATEWAY,
                         {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn})
    untrusted_role = _role(ctx, iam, "sim2real-xsvc-trust-fn-", _TRUST_FUNCTIONS,
                           {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn})

    api_id = apigw.create_api(Name=ctx.unique_name("sim2real-xsvc-trust-api-"),
                              ProtocolType="HTTP", Tags=_TAG)["ApiId"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))
    endpoint = apigw.get_api(ApiId=api_id)["ApiEndpoint"]
    for path, role_arn in (("/allowed", allowed_role), ("/untrusted", untrusted_role)):
        integration = apigw.create_integration(
            ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationSubtype="SQS-SendMessage",
            PayloadFormatVersion="1.0", CredentialsArn=role_arn,
            RequestParameters={"QueueUrl": queue_url, "MessageBody": "$request.body"},
        )["IntegrationId"]
        apigw.create_route(ApiId=api_id, RouteKey=f"POST {path}", AuthorizationType="AWS_IAM",
                           Target=f"integrations/{integration}")
    apigw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)

    caller_trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    })
    caller_arn = _role(ctx, iam, "sim2real-xsvc-trust-call-", caller_trust, {
        "Effect": "Allow", "Action": "execute-api:Invoke",
        "Resource": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    })
    creds = _assume(sts, caller_arn, "integration-caller")

    stage = ctx.stage_url(endpoint, "$default")
    token = ctx.unique_name("m-")

    status, text = _served(ctx, f"{stage}/allowed", f"allowed-{token}", creds)
    assert status == 200, (
        f"the route whose role API Gateway may assume answered {status}: {text[:300]!r}"
    )
    sent = _send_result(text)
    latency, first = _wait_for(sqs, queue_url, f"allowed-{token}", 120)
    digest = hashlib.md5(f"allowed-{token}".encode()).hexdigest()
    assert sent.get("MD5OfMessageBody") == digest, (
        f"the relayed MD5OfMessageBody {sent.get('MD5OfMessageBody')!r} is not {digest!r}"
    )
    assert sent.get("MessageId") == first[f"allowed-{token}"], (
        "the relayed MessageId is not the id of the message the queue holds"
    )

    status, text = _post(ctx, f"{stage}/untrusted", f"untrusted-{token}", creds)
    assert status == 500, (
        f"a role API Gateway may not assume must fail the request with 500, got {status}: "
        f"{text[:300]!r}"
    )
    body = _json_body(text)
    assert body == {"message": "Internal Server Error"}, (
        f"the 500 body was {body!r}, not {{'message': 'Internal Server Error'}}"
    )
    leaked = _absent_for(lambda: _bodies(sqs, queue_url), latency)
    assert leaked == [], f"a message reached the queue through the untrusted role: {leaked!r}"

    iam.update_assume_role_policy(RoleName=untrusted_role.rsplit("/", 1)[-1],
                                  PolicyDocument=_TRUST_GATEWAY)
    status, text = _served_once_trusted(ctx, f"{stage}/untrusted", f"restored-{token}", creds)
    assert status == 200, (
        f"the same route answered {status} after its role came to trust API Gateway: "
        f"{text[:300]!r}"
    )
    sent = _send_result(text)
    _, seen = _wait_for(sqs, queue_url, f"restored-{token}", 120)
    digest = hashlib.md5(f"restored-{token}".encode()).hexdigest()
    assert sent.get("MD5OfMessageBody") == digest, (
        f"the restored route relayed MD5OfMessageBody {sent.get('MD5OfMessageBody')!r}, "
        f"not {digest!r}"
    )
    assert sent.get("MessageId") == seen[f"restored-{token}"], (
        "the restored route relayed a MessageId that is not the queued message's id"
    )
    assert f"untrusted-{token}" not in seen, f"the refused body surfaced later: {sorted(seen)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
