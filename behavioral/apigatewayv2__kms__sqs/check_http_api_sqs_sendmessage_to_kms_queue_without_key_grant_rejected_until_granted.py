"""http-api-sqs-sendmessage-to-kms-queue-without-key-grant-rejected-until-granted."""

from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-sqs-sendmessage-to-kms-queue-without-key-grant-rejected-until-granted"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "kms", "sqs"]

_TAG = {"sim2real": "apigw-sqs-kms-denied"}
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


def _retire_key(kms, key_id):
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _drop_queue(sqs, queue_url, queue_name, budget_s=40.0, cap_s=None):
    """Delete the queue and wait until GetQueueUrl no longer finds it, before its key retires."""
    sqs.delete_queue(QueueUrl=queue_url)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sqs.get_queue_url(QueueName=queue_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AWS.SimpleQueueService.NonExistentQueue":
                return
            raise
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"queue {queue_name!r} still resolves after DeleteQueue: the run budget ended "
                    "first; not graded"
                )
            raise AssertionError(f"queue {queue_name!r} still resolves after DeleteQueue")
        time.sleep(2)


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _grant(queue_arn, key_arn, with_key):
    stmts = [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]
    if with_key:
        stmts.append(
            {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": key_arn}
        )
    return json.dumps({"Version": "2012-10-17", "Statement": stmts})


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


def _post_assumed(ctx, url, payload):
    """One POST, re-sent only while API Gateway answers 500: a new role assumable on some hosts."""
    delay = 1.0
    for attempt in range(6):
        status, text = _post(ctx, url, payload)
        if status != 500 or attempt == 5:
            return status, text
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    return status, text


def _post_until(ctx, url, payload, what):
    """Re-post while a role's permissions propagate; at most 10 tries with backoff."""
    last = None
    delay = 1.0
    cap_s = 600.0
    timeout_s = _budget_s(ctx, cap_s, 30.0)
    deadline = time.monotonic() + timeout_s
    for _ in range(10):
        last = _post(ctx, url, payload)
        if last[0] == 200:
            return last
        if time.monotonic() + delay > deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    f"{what}: expected HTTP 200, last answer {last!r}: the run budget ended first; "
                    "not graded"
                )
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what}: expected HTTP 200, last answer {last!r}")


def _await_bodies(ctx, sqs, queue_url, want):
    """Receive and delete until every body in ``want`` has arrived; return all bodies seen."""
    seen = []
    cap_s = 90.0
    timeout_s = _budget_s(ctx, cap_s, 30.0)
    deadline = time.monotonic() + timeout_s
    while not set(want) <= set(seen):
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
        for m in got.get("Messages", []):
            seen.append(m["Body"])
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
        if time.monotonic() > deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    f"bodies {want!r} never all arrived; saw {seen!r}: the run budget ended first; "
                    "not graded"
                )
            raise AssertionError(f"bodies {want!r} never all arrived; saw {seen!r}")
    return seen


def _drain_empty(ctx, sqs, queue_url, hold_s):
    """Long-poll the queue for ``hold_s`` seconds; return any bodies that still arrive."""
    late = []
    window_s = _budget_s(ctx, hold_s, 60.0)
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
        for m in got.get("Messages", []):
            late.append(m["Body"])
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    if not late and window_s < hold_s:
        raise TimeoutError("the quiet window: the run budget ended first; not graded")
    return late


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """SQS-SendMessage to a queue encrypted with a customer key is refused for a route whose role
    may send but not use the key, and enqueues nothing, while a twin route with key access
    delivers; granting the key actions makes the same route deliver."""
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")
    marker = ctx.unique_name("sim2real-xsvc-enc-")

    key = kms.create_key(
        Description="sim2real queue encryption key",
        Tags=[{"TagKey": k, "TagValue": v} for k, v in _TAG.items()],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    # Registered first so it runs last, after the queue is confirmed gone.
    ctx.on_cleanup(lambda: _retire_key(kms, key_id))

    queue_name = ctx.unique_name("sim2real-xsvc-encq-")
    queue_url = sqs.create_queue(
        QueueName=queue_name, Attributes={"KmsMasterKeyId": key_arn}, tags=_TAG
    )["QueueUrl"]
    ctx.on_cleanup(
        _gone(
            lambda: _drop_queue(sqs, queue_url, queue_name),
            "AWS.SimpleQueueService.NonExistentQueue",
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    roles = {}
    for label, with_key in (("enc-short", False), ("enc-full", True)):
        role = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
        arn = iam.create_role(
            RoleName=role,
            AssumeRolePolicyDocument=json.dumps(_TRUST),
            Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
        )["Role"]["Arn"]
        ctx.on_cleanup(_gone(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
        iam.put_role_policy(
            RoleName=role, PolicyName="send", PolicyDocument=_grant(queue_arn, key_arn, with_key)
        )
        roles[label] = (role, arn)
    short_role, short_arn = roles["enc-short"]

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-encapi-"), ProtocolType="HTTP", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_gone(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    for path, role_arn in (("/send", roles["enc-full"][1]), ("/short", short_arn)):
        integ = agw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationSubtype="SQS-SendMessage",
            PayloadFormatVersion="1.0",
            CredentialsArn=role_arn,
            RequestParameters={"QueueUrl": queue_url, "MessageBody": "$request.body.note"},
        )["IntegrationId"]
        agw.create_route(
            ApiId=api_id,
            RouteKey=f"POST {path}",
            Target=f"integrations/{integ}",
            AuthorizationType="AWS_IAM",
        )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    first = f"{marker}-first"
    _post_until(ctx, f"{base}/send", {"note": first}, "the route whose role may use the key")

    refused = f"{marker}-refused"
    status, text = _post_assumed(ctx, f"{base}/short", {"note": refused})
    assert status == 400, f"a role without key access must be refused with 400, got {status}: {text!r}"
    code = _xml_field(text, "Code")
    message = _xml_field(text, "Message")
    # The assumed-role session name and KMS's request id are minted per request; the rest is known.
    prefix = f"User: arn:aws:sts::{ctx.account}:assumed-role/{short_role}/"
    session = message[len(prefix):].split(" ", 1)[0] if message.startswith(prefix) else ""
    request_id = message.rsplit("Request ID: ", 1)[-1].split(";", 1)[0] if "Request ID: " in message else ""
    expected = (
        f"{prefix}{session} is not authorized to perform: kms:GenerateDataKey on resource: {key_arn} "
        f"because no identity-based policy allows the kms:GenerateDataKey action (Service: AWSKMS; "
        f"Status Code: 400; Error Code: AccessDeniedException; Request ID: {request_id}; Proxy: null)"
    )
    assert (code, message) == ("KMS.AccessDeniedException", expected), (
        f"expected SQS's KMS refusal naming the route's role and this key, got {(code, message)!r}"
    )
    assert re.fullmatch(r"[0-9]+", session), f"session name is not a digit string: {session!r}"
    assert re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", request_id
    ), f"KMS request id is not a lowercase UUID: {request_id!r}"

    second = f"{marker}-second"
    sent_at = time.monotonic()
    status, text = _post_assumed(ctx, f"{base}/send", {"note": second})
    assert status == 200, f"the route with key access must keep delivering, got {status}: {text!r}"
    seen = _await_bodies(ctx, sqs, queue_url, [first, second])
    latency = time.monotonic() - sent_at
    # Hold for three times the twin's own delivery latency (at least 15 s) so a refused body
    # enqueued late would surface, then read the queue's own count as a second observable.
    seen += _drain_empty(ctx, sqs, queue_url, max(3 * latency, 15.0))
    assert refused not in seen, f"the refused body reached the encrypted queue: {seen!r}"
    assert sorted(seen) == sorted([first, second]), (
        f"the encrypted queue must hold only the two permitted bodies, got {seen!r}"
    )
    depth = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["ApproximateNumberOfMessages"]
    )["Attributes"]["ApproximateNumberOfMessages"]
    assert depth == "0", f"the drained encrypted queue must report no messages, got {depth!r}"

    iam.put_role_policy(
        RoleName=short_role, PolicyName="send", PolicyDocument=_grant(queue_arn, key_arn, True)
    )
    granted = f"{marker}-granted"
    _post_until(ctx, f"{base}/short", {"note": granted}, "the route after the key grant")
    after = _await_bodies(ctx, sqs, queue_url, [granted])
    assert refused not in after, f"the refused body surfaced after the grant: {after!r}"
    attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["KmsMasterKeyId"])["Attributes"]
    assert attrs.get("KmsMasterKeyId") == key_arn, f"the queue must still name its key, got {attrs!r}"

    # The queue goes before its key is retired, so nothing still encrypts with it.
    agw.delete_api(ApiId=api_id)
    _drop_queue(sqs, queue_url, queue_name, budget_s=_budget_s(ctx, 90.0, 30.0), cap_s=90.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
