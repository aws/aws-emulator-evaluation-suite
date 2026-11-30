"""aws-proxy-subtype-sqs-receivemessage-above-ten-messages-rejected."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-proxy-subtype-sqs-receivemessage-above-ten-messages-rejected"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "sqs"]

_NS = "{http://queue.amazonaws.com/doc/2012-11-05/}"
_LABELS = {"sim2real": "httpapi-sqs-receive-cap"}
_SENT = 12


def _unless_gone(undo, *gone_codes):
    def _go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _ssl_for(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url):
    """(status, text) of a SigV4-signed GET to the HTTP API.

    An auto-deployed route can answer 404, or its new host fail to resolve, while the deployment
    spreads; neither reaches an integration, so up to eight such answers are retried with backoff.
    """
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    for attempt in range(8):
        signed = AWSRequest(method="GET", url=url)
        SigV4Auth(frozen, "execute-api", ctx.region).add_auth(signed)
        req = urllib.request.Request(url, method="GET", headers=dict(signed.headers))
        try:
            with urllib.request.urlopen(req, timeout=30, context=_ssl_for(ctx.http_verify)) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status, text = exc.code, exc.read().decode("utf-8", "replace")
        except urllib.error.URLError as exc:
            status, text = None, f"transport error: {exc.reason}"
        if status is not None and status != 404:
            return status, text
        time.sleep(min(1.5 * (attempt + 1), 8.0))
    return status, text


def _get_through(ctx, url, retry_on, budget_s=120.0):
    """Signed GETs until the status leaves ``retry_on``, backing off; returns the last answer."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status, text = _signed_get(ctx, url)
        # SQS refusing a role session that is not usable yet is propagation too.
        unready = status in retry_on or (
            status == 403 and "The security token included in the request is invalid." in text
        )
        if not unready or time.monotonic() + pause > deadline:
            return status, text
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _batch(text):
    """(MessageId, Body, ReceiptHandle) for each message of a ReceiveMessageResponse."""
    root = ET.fromstring(text)
    return [
        (m.findtext(f"{_NS}MessageId"), m.findtext(f"{_NS}Body"), m.findtext(f"{_NS}ReceiptHandle"))
        for m in root.iter(f"{_NS}Message")
    ]


def _fault(text):
    """(Code, Message) of an SQS query-protocol ErrorResponse."""
    root = ET.fromstring(text)
    err = root.find(f"{_NS}Error")
    assert err is not None, f"no Error element in the refusal body {text[:300]!r}"
    return err.findtext(f"{_NS}Code"), err.findtext(f"{_NS}Message")


def _route(agw, api_id, role_arn, queue_url, path, max_messages):
    integ = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="SQS-ReceiveMessage",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters={
            "QueueUrl": queue_url,
            "MaxNumberOfMessages": max_messages,
            "VisibilityTimeout": "300",
            "WaitTimeSeconds": "5",
        },
    )["IntegrationId"]
    agw.create_route(
        ApiId=api_id,
        RouteKey=f"GET /{path}",
        Target=f"integrations/{integ}",
        AuthorizationType="AWS_IAM",
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """The SQS-ReceiveMessage subtype mapped to 11 messages is refused with SQS's range error and
    hides nothing; mapped to 10 it hands back the queue's twelve messages in batches of at most ten.
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cap-q-"), tags=_LABELS)[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _unless_gone(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-cap-role-")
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
        Tags=[{"Key": k, "Value": v} for k, v in _LABELS.items()],
    )["Role"]["Arn"]

    def _drop_role():
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_unless_gone(_drop_role, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="receive-only",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sqs:ReceiveMessage", "Resource": queue_arn}],
            }
        ),
    )

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-cap-api-"), ProtocolType="HTTP", Tags=_LABELS
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_unless_gone(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    _route(agw, api_id, role_arn, queue_url, "ten", "10")
    _route(agw, api_id, role_arn, queue_url, "eleven", "11")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_LABELS)
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    # Each route's deployment, role session and policy take effect late: wait for both routes,
    # through those answers only, before any message exists to be received.
    status, text = _get_through(ctx, f"{base}/ten", (403, 404, 500))
    assert (status, _batch(text) if status == 200 else None) == (200, []), (
        f"MaxNumberOfMessages 10 on an empty queue must answer an empty batch, got {status}: "
        f"{text[:300]!r}"
    )
    status, text = _get_through(ctx, f"{base}/eleven", (403, 404, 500))
    assert status == 400, f"MaxNumberOfMessages 11 must be refused with a 400, got {status}: {text[:300]!r}"
    assert _fault(text) == (
        "InvalidParameterValue",
        "Value 11 for parameter MaxNumberOfMessages is invalid. Reason: Must be between 1 and 10, "
        "if provided.",
    ), f"the refusal must be SQS's range error, got {_fault(text)!r}"

    sent = {}
    for i in range(_SENT):
        body = f"parcel-{i:02d}"
        sent[sqs.send_message(QueueUrl=queue_url, MessageBody=body)["MessageId"]] = body
    status, text = _signed_get(ctx, f"{base}/eleven")
    assert (status, _fault(text) if status == 400 else None) == (
        400,
        (
            "InvalidParameterValue",
            "Value 11 for parameter MaxNumberOfMessages is invalid. Reason: Must be between 1 and "
            "10, if provided.",
        ),
    ), f"with messages queued, 11 must still be refused, got {status}: {text[:300]!r}"

    seen = {}
    largest = 0
    handles = []
    gateway_errors = 0
    for _ in range(20):
        if len(seen) == _SENT:
            break
        status, text = _signed_get(ctx, f"{base}/ten")
        # A late role session can still surface as the gateway's own 500; at most five are waited out.
        if status == 500 and gateway_errors < 5:
            gateway_errors += 1
            time.sleep(2.0 * gateway_errors)
            continue
        assert status == 200, f"MaxNumberOfMessages 10 must be served, got {status}: {text[:300]!r}"
        batch = _batch(text)
        largest = max(largest, len(batch))
        for message_id, body, handle in batch:
            seen[message_id] = body
            handles.append(handle)
    assert len(seen) == _SENT, (
        f"only {len(seen)} of {_SENT} messages came back through the gateway in 20 receives"
    )
    assert seen == sent, f"the drained messages {sorted(seen.values())!r} differ from those sent"
    assert 1 <= largest <= 10, f"a batch held {largest} messages; the subtype caps a batch at 10"

    for i in range(0, len(handles), 10):
        chunk = handles[i : i + 10]
        out = sqs.delete_message_batch(
            QueueUrl=queue_url,
            Entries=[{"Id": str(n), "ReceiptHandle": h} for n, h in enumerate(chunk)],
        )
        assert not out.get("Failed"), f"receipt handles from the gateway were refused: {out['Failed']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
