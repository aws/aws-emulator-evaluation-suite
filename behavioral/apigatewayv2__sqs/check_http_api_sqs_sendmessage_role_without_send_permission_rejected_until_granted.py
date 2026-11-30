"""http-api-sqs-sendmessage-role-without-send-permission-rejected-until-granted."""

from __future__ import annotations

import hashlib
import json
import time
import xml.etree.ElementTree as ET

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-sqs-sendmessage-role-without-send-permission-rejected-until-granted"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "sqs"]

_TAG = {"sim2real": "apigw-sqs-send-denied"}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _gone(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _make_role(ctx, iam, label, actions, queue_arn):
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="queue-access",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": actions, "Resource": queue_arn}],
            }
        ),
    )
    return role, arn


def _xml_field(text, name):
    """The text of the first element called ``name`` in an SQS query-protocol XML body."""
    for el in ET.fromstring(text).iter():
        if el.tag.rsplit("}", 1)[-1] == name:
            return el.text or ""
    raise AssertionError(f"no <{name}> element in the SQS answer: {text!r}")


def _post(ctx, url, payload):
    """One SigV4-signed POST of ``payload`` as JSON; returns (status, text)."""
    body = json.dumps(payload).encode()
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=body, headers=dict(req.headers), verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.text


def _post_until(ctx, url, payload, want, what):
    """Re-post while IAM or the stage are still settling; at most 10 tries with backoff."""
    last = None
    delay = 1.0
    for _ in range(10):
        last = _post(ctx, url, payload)
        if last[0] == want:
            return last
        if ctx.time_left() < delay + 30:
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what}: expected HTTP {want}, last answer {last!r}")


def _drain(sqs, queue_url):
    """Receive and delete every message currently visible; the bodies, in receive order."""
    bodies = []
    while True:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
        msgs = got.get("Messages", [])
        if not msgs:
            return bodies
        for m in msgs:
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])


def _await_body(ctx, sqs, queue_url, body, seen):
    """Drain into ``seen`` until ``body`` has arrived; bounded by the check's time left."""
    deadline = time.monotonic() + min(90.0, ctx.time_left() - 30)
    while body not in seen:
        seen.extend(_drain(sqs, queue_url))
        if body in seen:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"message {body!r} never reached the queue; saw {seen!r}")
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An SQS-SendMessage route whose credentials role lacks sqs:SendMessage gets SQS's own
    AccessDenied passed back and enqueues nothing, while a permitted twin route delivers; granting
    that one action makes the same route deliver, its MD5OfMessageBody matching the posted body."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")
    marker = ctx.unique_name("sim2real-xsvc-msg-")

    queue_name = ctx.unique_name("sim2real-xsvc-sendq-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(
        _gone(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    # The refused role holds a real queue permission, just not the one SendMessage needs.
    short_role, short_arn = _make_role(ctx, iam, "sqs-short", ["sqs:GetQueueAttributes"], queue_arn)
    _, full_arn = _make_role(ctx, iam, "sqs-full", ["sqs:SendMessage"], queue_arn)

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-sqsapi-"), ProtocolType="HTTP", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_gone(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    for path, role_arn in (("/send", full_arn), ("/short", short_arn)):
        integ = agw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationSubtype="SQS-SendMessage",
            PayloadFormatVersion="1.0",
            CredentialsArn=role_arn,
            RequestParameters={"QueueUrl": queue_url, "MessageBody": "$request.body.text"},
        )["IntegrationId"]
        agw.create_route(
            ApiId=api_id,
            RouteKey=f"POST {path}",
            Target=f"integrations/{integ}",
            AuthorizationType="AWS_IAM",
        )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    seen: list = []
    first = f"{marker}-first"
    _post_until(ctx, f"{base}/send", {"text": first}, 200, "the permitted route sending to SQS")
    _await_body(ctx, sqs, queue_url, first, seen)

    refused = f"{marker}-refused"
    status, text = _post(ctx, f"{base}/short", {"text": refused})
    assert status == 403, f"a role without sqs:SendMessage must be refused with 403, got {status}: {text!r}"
    code = _xml_field(text, "Code")
    message = _xml_field(text, "Message")
    # The assumed-role session name is minted per request; everything around it is known.
    prefix = f"User: arn:aws:sts::{ctx.account}:assumed-role/{short_role}/"
    session = message[len(prefix):].split(" ", 1)[0] if message.startswith(prefix) else ""
    expected = (
        f"{prefix}{session} is not authorized to perform: sqs:sendmessage on resource: "
        f"{queue_arn} because no identity-based policy allows the sqs:sendmessage action"
    )
    assert (code, message) == ("AccessDenied", expected) and session, (
        f"expected SQS's AccessDenied for the route's own role, got {(code, message)!r}"
    )

    second = f"{marker}-second"
    status, text = _post(ctx, f"{base}/send", {"text": second})
    assert status == 200, f"the permitted route must keep delivering, got {status}: {text!r}"
    _await_body(ctx, sqs, queue_url, second, seen)
    seen.extend(_drain(sqs, queue_url))
    assert refused not in seen, f"the refused request still enqueued its body: {seen!r}"
    assert seen == [first, second], f"the queue must hold only the two permitted bodies, got {seen!r}"

    iam.put_role_policy(
        RoleName=short_role,
        PolicyName="queue-access",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["sqs:GetQueueAttributes", "sqs:SendMessage"],
                        "Resource": queue_arn,
                    }
                ],
            }
        ),
    )
    granted = f"{marker}-granted"
    _, text = _post_until(ctx, f"{base}/short", {"text": granted}, 200, "the route after the grant")
    want_md5 = hashlib.md5(granted.encode()).hexdigest()
    assert _xml_field(text, "MD5OfMessageBody") == want_md5, (
        f"SendMessage's MD5OfMessageBody must be the MD5 of the mapped body {want_md5!r}, got {text!r}"
    )
    after: list = []
    _await_body(ctx, sqs, queue_url, granted, after)
    assert refused not in after, f"the earlier refused body surfaced after the grant: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
