"""https-publish-outside-the-certificate-policy-is-rejected-and-never-reaches-the-rule-queue."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import ssl
import tempfile
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "https-publish-outside-the-certificate-policy-is-rejected-and-never-reaches-the-rule-queue"
GROUP = "https-publish"
SERVICES = ["iot", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _resolvable(ctx, host: str, port: int) -> str:
    """The published data host once it resolves; a newly described endpoint can lag in DNS."""
    last = None
    for _ in range(25):
        try:
            socket.getaddrinfo(*ctx.endpoint_host(host, port))
            return host
        except OSError as exc:
            last = exc
            time.sleep(2)
    raise AssertionError(f"the published data endpoint never resolved: {last!r}")


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _retire_certificate(iot, cert_id: str, cert_arn: str, policy: str) -> None:
    try:
        iot.detach_policy(policyName=policy, target=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _publish(ctx, host: str, cert: tuple[str, str], topic: str, payload: dict) -> tuple[int, dict]:
    """POST one message to /topics/<topic>?qos=1 over mutual TLS on 8443."""
    base, headers = ctx.endpoint_route(host, aws_port=8443)
    url = f"{base.rstrip('/')}/topics/{urllib.parse.quote(topic, safe='')}"
    try:
        resp = requests.post(url, params={"qos": "1"}, data=json.dumps(payload).encode(),
                             headers=headers, cert=cert, verify=ctx.http_verify, timeout=30)
    except requests.RequestException as exc:
        raise AssertionError(f"the data endpoint could not be reached over mutual TLS: {exc!r}") from exc
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, {"_raw": resp.text[:300]}


def _drain(sqs, url: str) -> list[dict]:
    """One receive; every message is deleted and returned as its parsed body."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = []
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        bodies.append(json.loads(msg["Body"]))
    return bodies


def _await_marker(sqs, url: str, marker: str, budget_s: float = 90.0) -> tuple[float, dict]:
    """Seconds until the queue yields the message carrying ``marker``, and that message."""
    start = time.monotonic()
    seen: list[dict] = []
    while time.monotonic() - start < budget_s:
        for body in _drain(sqs, url):
            if body.get("marker") == marker:
                return time.monotonic() - start, body
            seen.append(body)
    raise AssertionError(f"no queued message carried {marker!r} within {budget_s}s; saw {seen!r}")


def _first_delivery(ctx, sqs, url, host, pair, topic, rounds: int = 6, round_s: float = 20.0):
    """Publish fresh markers until one is queued: a new rule and its role reach the rules engine
    eventually. Returns (latency of the marker that landed, its queued body, last publish answer).
    """
    sent: dict[str, float] = {}
    answer: tuple[int, dict] = (0, {})
    for _ in range(rounds):
        marker = ctx.unique_name("granted-")
        for attempt in range(10):
            answer = _publish(ctx, host, pair, topic, {"marker": marker})
            if answer[0] != 403:
                break
            time.sleep(min(2 ** attempt, 8))
        assert answer[0] == 200, f"the granted-topic publish answered {answer!r}"
        sent[marker] = time.monotonic()
        deadline = time.monotonic() + round_s
        while time.monotonic() < deadline:
            for body in _drain(sqs, url):
                if body.get("marker") in sent:
                    return time.monotonic() - sent[body["marker"]], body, answer
    raise AssertionError(f"none of {len(sent)} accepted granted-topic publishes reached the queue")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An HTTPS publish by a certificate to a topic its policy does not grant is refused with 403
    and never reaches the rule's queue, while its granted topic is delivered with principal().

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/http.html
    """
    iot, sqs, iam = ctx.client("iot"), ctx.client("sqs"), ctx.client("iam")
    host = _resolvable(
        ctx, iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], 8443)

    root = f"sim2real/{ctx.unique_name('hp')}"
    granted, refused = f"{root}/granted", f"{root}/refused"

    role = ctx.unique_name("sim2real-iot-sqs-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    queue = ctx.unique_name("sim2real-iot-https-")
    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    iam.put_role_policy(
        RoleName=role, PolicyName="send",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )

    rule = ctx.unique_name("sim2real_https_").replace("-", "_")
    payload = {
        "sql": f"SELECT marker, principal() AS who, topic() AS via FROM '{root}/+'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"sqs": {"roleArn": role_arn, "queueUrl": queue_url, "useBase64": False}}],
    }
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=payload)
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by the rules engine.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: iot.delete_topic_rule(ruleName=rule),
                             "ResourceNotFoundException"))

    policy = ctx.unique_name("sim2real-iot-https-pol-")
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iot:Publish",
                           "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/{granted}"}],
        }),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))
    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id, cert_arn, policy),
                             "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    thumbprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert["certificatePem"])).hexdigest()

    workdir = tempfile.mkdtemp(prefix="sim2real-iot-https-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    pair = (os.path.join(workdir, "cert.pem"), os.path.join(workdir, "key.pem"))
    with open(pair[0], "w") as fh:
        fh.write(cert["certificatePem"])
    with open(pair[1], "w") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])

    # Positive control: the granted topic is accepted and queued with the publisher's identity.
    latency, delivered, (_, body) = _first_delivery(
        ctx, sqs, queue_url, host, pair, granted)
    assert body.get("message") == "OK" and sorted(body) == ["message", "traceId"], (
        f"the accepted publish answered {body!r}"
    )
    queued = {k: v for k, v in delivered.items() if k != "marker"}
    assert sorted(delivered) == ["marker", "via", "who"] and queued == {"who": thumbprint, "via": granted}, (
        f"the rule queued {delivered!r}; expected the marker, the certificate's SHA-256 thumbprint "
        f"and topic {granted!r}"
    )

    # The one broken thing: a topic under the same rule filter that the policy does not grant.
    blocked = ctx.unique_name("refused-")
    status, body = _publish(ctx, host, pair, refused, {"marker": blocked})
    assert status == 403, f"the ungranted-topic publish answered {status}: {body!r}"
    assert sorted(body) == ["message", "traceId"] and body["message"] is None, (
        f"the refused publish answered {body!r}"
    )

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    leaked: list[dict] = []
    while time.monotonic() < deadline:
        leaked.extend(b for b in _drain(sqs, queue_url) if b.get("marker") == blocked)
    assert leaked == [], f"the refused publish reached the queue: {leaked!r}"

    # The same certificate, rule and queue still deliver the granted topic after the refusal.
    second = ctx.unique_name("granted-")
    status, body = _publish(ctx, host, pair, granted, {"marker": second})
    assert status == 200, f"the granted-topic publish after the refusal answered {status}: {body!r}"
    _, again = _await_marker(sqs, queue_url, second)
    assert again["who"] == thumbprint and again["via"] == granted, (
        f"the publish after the refusal was queued as {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
