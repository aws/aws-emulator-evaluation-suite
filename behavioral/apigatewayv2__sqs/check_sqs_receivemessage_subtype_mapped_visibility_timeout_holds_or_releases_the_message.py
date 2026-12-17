"""sqs-receivemessage-subtype-mapped-visibility-timeout-holds-or-releases-the-message."""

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

CHECK = "sqs-receivemessage-subtype-mapped-visibility-timeout-holds-or-releases-the-message"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "sqs"]

_SQS_XMLNS = "{http://queue.amazonaws.com/doc/2012-11-05/}"
_TAG = {"sim2real": "httpapi-receive-visibility"}
_HOLD_S = "600"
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


def _direct_receive(sqs, queue_url):
    """The message a one-slot direct long-poll receive returns, left visible again at once."""
    return sqs.receive_message(
        QueueUrl=queue_url,
        MaxNumberOfMessages=1,
        WaitTimeSeconds=5,
        VisibilityTimeout=0,
        AttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])


def _attach_route(agw, api_id, role_arn, queue_url, path, visibility):
    integration = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="SQS-ReceiveMessage",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters={
            "QueueUrl": queue_url,
            "MaxNumberOfMessages": "1",
            "WaitTimeSeconds": "5",
            "VisibilityTimeout": visibility,
        },
    )
    agw.create_route(
        ApiId=api_id,
        RouteKey=f"GET /{path}",
        Target=f"integrations/{integration['IntegrationId']}",
        AuthorizationType="AWS_IAM",
    )
    return integration


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An SQS-ReceiveMessage subtype route maps VisibilityTimeout onto the receive it makes: 0 leaves
    the message receivable at once, 600 hides it past the queue's 1 s default until its own receipt
    handle releases it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-aws-services-reference.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    # A 1 s queue default makes a message the mapping did not hide visible again within seconds.
    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-vis-q-"),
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

    role_name = ctx.unique_name("sim2real-xsvc-vis-role-")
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
        Name=ctx.unique_name("sim2real-xsvc-vis-api-"), ProtocolType="HTTP", Tags=_TAG
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    release = _attach_route(agw, api_id, role_arn, queue_url, "release", "0")
    hold = _attach_route(agw, api_id, role_arn, queue_url, "hold", _HOLD_S)
    stored = {
        i["IntegrationId"]: i["RequestParameters"].get("VisibilityTimeout")
        for i in agw.get_integrations(ApiId=api_id)["Items"]
    }
    assert stored == {release["IntegrationId"]: "0", hold["IntegrationId"]: _HOLD_S}, (
        f"GetIntegrations must keep each route's mapped VisibilityTimeout, got {stored!r}"
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    # Both routes must serve before a message exists, so no warm-up receive can touch it.
    for path in ("release", "hold"):
        status, body = _until_served(ctx, f"{base}/{path}")
        assert status == 200 and _received(body) == [], (
            f"GET /{path} on the empty queue must answer 200 with no message, got {status}: "
            f"{body[:300]!r}"
        )

    marker = ctx.unique_name("sim2real-parcel-")
    message_id = sqs.send_message(QueueUrl=queue_url, MessageBody=marker)["MessageId"]

    status, body = _call_route(ctx, f"{base}/release")
    assert status == 200, f"GET /release must be served, got {status}: {body[:300]!r}"
    got = [(mid, text) for mid, text, _ in _received(body)]
    assert got == [(message_id, marker)], f"GET /release must hand back the message, got {got!r}"

    again = _direct_receive(sqs, queue_url)
    seen = [(m["MessageId"], m["Attributes"]["ApproximateReceiveCount"]) for m in again]
    assert seen == [(message_id, "2")], (
        "after a VisibilityTimeout 0 receive the message must be receivable at once, as its "
        f"second receive; got {seen!r}"
    )

    status, body = _call_route(ctx, f"{base}/hold")
    assert status == 200, f"GET /hold must be served, got {status}: {body[:300]!r}"
    held = _received(body)
    assert [(mid, text) for mid, text, _ in held] == [(message_id, marker)], (
        f"GET /hold must hand back the message, got {held!r}"
    )
    handle = held[0][2]

    # Past the queue's own default, only the mapped 600 s still hides the message.
    time.sleep(_QUEUE_DEFAULT_S + 2)
    hidden = _direct_receive(sqs, queue_url)
    assert hidden == [], (
        f"a message received with VisibilityTimeout {_HOLD_S} must stay hidden past the queue's "
        f"{_QUEUE_DEFAULT_S} s default, but a receive returned "
        f"{[m['MessageId'] == message_id for m in hidden]!r}"
    )
    status, body = _call_route(ctx, f"{base}/release")
    assert (status, _received(body) if status == 200 else None) == (200, []), (
        f"the held message must not reach GET /release either, got {status}: {body[:300]!r}"
    )

    sqs.change_message_visibility(QueueUrl=queue_url, ReceiptHandle=handle, VisibilityTimeout=0)
    back = _direct_receive(sqs, queue_url)
    seen = [(m["MessageId"], m["Attributes"]["ApproximateReceiveCount"]) for m in back]
    assert seen == [(message_id, "4")], (
        "the receipt handle GET /hold returned must release the message, seen as its fourth "
        f"receive; got {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
