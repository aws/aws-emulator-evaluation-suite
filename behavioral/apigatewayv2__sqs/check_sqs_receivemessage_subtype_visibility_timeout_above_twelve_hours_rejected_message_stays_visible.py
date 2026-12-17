"""sqs-receivemessage-subtype-visibility-timeout-above-twelve-hours-rejected-message-stays-visible."""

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

CHECK = "sqs-receivemessage-subtype-visibility-timeout-above-twelve-hours-rejected-message-stays-visible"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "sqs"]

_SQS_XMLNS = "{http://queue.amazonaws.com/doc/2012-11-05/}"
_TAG = {"sim2real": "httpapi-receive-visibility-cap"}
_MAX_VISIBILITY_S = 43200
_QUEUE_DEFAULT_S = 1


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _call_route(ctx, url):
    """(status, body) of one SigV4-signed GET; a transport failure is status None."""
    creds = ctx.client("sts")._get_credentials().get_frozen_credentials()
    request = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(request)
    raw = urllib.request.Request(url, method="GET", headers=dict(request.headers))
    try:
        with urllib.request.urlopen(raw, timeout=40, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, f"transport error: {exc}"


def _until_served(ctx, url, want_s=150.0):
    """Signed GETs until the route stops answering with a not-yet-ready status.

    A fresh auto-deployed route answers 404, and a fresh role session 403 or 500, for a while.
    """
    left = ctx.time_left()
    budget = want_s if left is None else max(5.0, min(want_s, left - 60.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    for _ in range(10):
        status, body = _call_route(ctx, url)
        if status not in (None, 403, 404, 500) or time.monotonic() + pause > deadline:
            return status, body
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    return status, body


def _received(body):
    """[(MessageId, Body, ReceiptHandle)] of a ReceiveMessageResponse document."""
    doc = ET.fromstring(body)
    return [
        (
            msg.findtext(f"{_SQS_XMLNS}MessageId"),
            msg.findtext(f"{_SQS_XMLNS}Body"),
            msg.findtext(f"{_SQS_XMLNS}ReceiptHandle"),
        )
        for msg in doc.iter(f"{_SQS_XMLNS}Message")
    ]


def _sqs_error(body):
    """(Code, Message) of the SQS ErrorResponse document a refused receive carries."""
    doc = ET.fromstring(body)
    err = doc.find(f"{_SQS_XMLNS}Error")
    assert err is not None, f"the refusal body has no Error element: {body[:300]!r}"
    return err.findtext(f"{_SQS_XMLNS}Code"), err.findtext(f"{_SQS_XMLNS}Message")


def _receive_counts(sqs, queue_url):
    """(MessageId, ApproximateReceiveCount) a one-slot direct receive sees, left visible at once."""
    msgs = sqs.receive_message(
        QueueUrl=queue_url,
        MaxNumberOfMessages=1,
        WaitTimeSeconds=5,
        VisibilityTimeout=0,
        AttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])
    return [(m["MessageId"], m["Attributes"]["ApproximateReceiveCount"]) for m in msgs]


def _attach_route(agw, api_id, role_arn, queue_url, path, visibility):
    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="SQS-ReceiveMessage",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters={
            "QueueUrl": queue_url,
            "MaxNumberOfMessages": "1",
            "WaitTimeSeconds": "5",
            "VisibilityTimeout": str(visibility),
        },
    )["IntegrationId"]
    agw.create_route(
        ApiId=api_id,
        RouteKey=f"GET /{path}",
        Target=f"integrations/{integration_id}",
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
    """An SQS-ReceiveMessage subtype route mapping VisibilityTimeout 43201 answers SQS's range error
    and receives nothing, while the same route at 43200, the maximum, receives the message and hides
    it past the queue's 1 s default.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    # A 1 s queue default makes a message the mapping did not hide visible again within seconds.
    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-viscap-q-"),
        Attributes={"VisibilityTimeout": str(_QUEUE_DEFAULT_S)},
        tags=_TAG,
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-viscap-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]

    def _remove_role():
        for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_teardown(_remove_role, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="receive-from-own-queue",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "sqs:ReceiveMessage", "Resource": queue_arn}
                ],
            }
        ),
    )

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-viscap-api-"), ProtocolType="HTTP", Tags=_TAG
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    _attach_route(agw, api_id, role_arn, queue_url, "at-limit", _MAX_VISIBILITY_S)
    _attach_route(agw, api_id, role_arn, queue_url, "over-limit", _MAX_VISIBILITY_S + 1)
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    # The at-limit route serving an empty receive proves the role and deployment are live.
    status, body = _until_served(ctx, f"{base}/at-limit")
    assert status == 200 and _received(body) == [], (
        f"GET /at-limit on the empty queue must answer 200 with no message, got {status}: "
        f"{body[:300]!r}"
    )

    marker = ctx.unique_name("sim2real-parcel-")
    message_id = sqs.send_message(QueueUrl=queue_url, MessageBody=marker)["MessageId"]

    expected = (
        "InvalidParameterValue",
        f"Value {_MAX_VISIBILITY_S + 1} for parameter VisibilityTimeout is invalid. "
        f"Reason: Must be between 0 and {_MAX_VISIBILITY_S}, if provided.",
    )
    status, body = _until_served(ctx, f"{base}/over-limit")
    assert status == 400, f"VisibilityTimeout 43201 must be refused with 400, got {status}: {body[:300]!r}"
    assert _sqs_error(body) == expected, (
        f"the refusal must be SQS's VisibilityTimeout range error, got {_sqs_error(body)!r}"
    )

    counts = _receive_counts(sqs, queue_url)
    assert counts == [(message_id, "1")], (
        "the refused receive must not have received the message: a direct receive must see it "
        f"as its first receive, got {counts!r}"
    )

    status, body = _call_route(ctx, f"{base}/at-limit")
    assert status == 200, f"VisibilityTimeout 43200 must be served, got {status}: {body[:300]!r}"
    got = [(mid, text) for mid, text, _ in _received(body)]
    assert got == [(message_id, marker)], f"GET /at-limit must hand back the message, got {got!r}"
    # Past the queue's own default, only the mapped 43200 s still hides the message.
    time.sleep(_QUEUE_DEFAULT_S + 2)
    counts = _receive_counts(sqs, queue_url)
    assert counts == [], (
        f"a message received with VisibilityTimeout 43200 must stay hidden past the queue's "
        f"{_QUEUE_DEFAULT_S} s default, got {counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
