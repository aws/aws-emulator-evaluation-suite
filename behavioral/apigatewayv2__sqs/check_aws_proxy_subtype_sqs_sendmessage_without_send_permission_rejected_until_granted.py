"""aws-proxy-subtype-sqs-sendmessage-without-send-permission-rejected-until-granted."""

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

CHECK = "aws-proxy-subtype-sqs-sendmessage-without-send-permission-rejected-until-granted"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "sqs"]

_QNS = "{http://queue.amazonaws.com/doc/2012-11-05/}"
_MARK = {"sim2real": "httpapi-sqs-send-grant"}


def _ignore_missing(undo, *gone_codes):
    def _invoke():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _invoke


def _ssl(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post_json(ctx, url, doc):
    """(status, text) of a SigV4-signed JSON POST to the HTTP API.

    An auto-deployed route can answer 404, or its new host fail to resolve, while the deployment
    spreads; neither reaches an integration, so up to eight such answers are retried with backoff.
    """
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    payload = json.dumps(doc).encode()
    for attempt in range(8):
        signed = AWSRequest(
            method="POST", url=url, data=payload, headers={"Content-Type": "application/json"}
        )
        SigV4Auth(frozen, "execute-api", ctx.region).add_auth(signed)
        req = urllib.request.Request(url, data=payload, method="POST", headers=dict(signed.headers))
        try:
            with urllib.request.urlopen(req, timeout=30, context=_ssl(ctx.http_verify)) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status, text = exc.code, exc.read().decode("utf-8", "replace")
        except urllib.error.URLError as exc:
            status, text = None, f"transport error: {exc.reason}"
        if status is not None and status != 404:
            return status, text
        time.sleep(min(1.5 * (attempt + 1), 8.0))
    return status, text


def _post_while(ctx, url, doc, retry, budget_s=150.0):
    """POST while ``retry(status, text)`` holds, backing off; returns the last (status, text)."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status, text = _post_json(ctx, url, doc)
        if not retry(status, text) or time.monotonic() + pause > deadline:
            return status, text
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _error_of(text):
    root = ET.fromstring(text)
    err = root.find(f"{_QNS}Error")
    assert err is not None, f"no Error element in the refusal body {text[:300]!r}"
    return err.findtext(f"{_QNS}Code"), err.findtext(f"{_QNS}Message")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An SQS-SendMessage subtype whose role lacks sqs:SendMessage is refused with SQS's access
    error and enqueues nothing; granting exactly that action delivers the next request's body.
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-send-q-"), tags=_MARK)[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _ignore_missing(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-send-role-")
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
        Tags=[{"Key": k, "Value": v} for k, v in _MARK.items()],
    )["Role"]["Arn"]

    def _drop_role():
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_ignore_missing(_drop_role, "NoSuchEntity"))

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-send-api-"), ProtocolType="HTTP", Tags=_MARK
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_ignore_missing(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integration = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="SQS-SendMessage",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters={"QueueUrl": queue_url, "MessageBody": "$request.body.note"},
    )["IntegrationId"]
    agw.create_route(
        ApiId=api_id,
        RouteKey="POST /notes",
        Target=f"integrations/{integration}",
        AuthorizationType="AWS_IAM",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_MARK)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/notes"

    # The stage and the role's first sessions take effect late: the gateway's 500 and SQS's
    # refusal of a not-yet-valid session token are waited out, nothing else.
    status, text = _post_while(
        ctx,
        url,
        {"note": "refused-note"},
        lambda s, t: s == 500
        or (s == 403 and "The security token included in the request is invalid." in t),
    )
    assert status == 403, f"a role without sqs:SendMessage must be refused, got {status}: {text[:300]!r}"
    code, message = _error_of(text)
    # The assumed-role session name is minted by the gateway per call: graded by shape only.
    head = f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/"
    session = message[len(head) :].split(" ", 1)[0] if message.startswith(head) else ""
    assert session and "/" not in session, f"no assumed-role session in the refusal {message!r}"
    assert (code, message) == (
        "AccessDenied",
        f"{head}{session} is not authorized to perform: sqs:sendmessage on resource: {queue_arn} "
        "because no identity-based policy allows the sqs:sendmessage action",
    ), f"the refusal must be SQS's identity-policy denial, got {(code, message)!r}"

    iam.put_role_policy(
        RoleName=role,
        PolicyName="send-only",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
            }
        ),
    )
    status, text = _post_while(ctx, url, {"note": "granted-note"}, lambda s, t: s in (403, 500))
    assert status == 200, f"granting sqs:SendMessage must let the request through, got {status}: {text[:300]!r}"
    minted = ET.fromstring(text).findtext(f".//{_QNS}MessageId")
    assert minted, f"the SendMessageResponse carries no MessageId: {text[:300]!r}"

    delivered = []
    for _ in range(6):
        got = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5, VisibilityTimeout=300
        ).get("Messages", [])
        delivered.extend((m["MessageId"], m["Body"]) for m in got)
        if delivered and not got:
            break
    assert delivered == [(minted, "granted-note")], (
        f"the queue must hold only the granted request's body under its minted id, got {delivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
