"""unsigned-call-to-iam-route-denied-sends-no-message."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unsigned-call-to-iam-route-denied-sends-no-message"
GROUP = "authorization"
SERVICES = ["apigatewayv2", "sqs"]

_TAG = {"sim2real": "iam-route-sqs-unsigned"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(probe, done, *, what: str, limit_s: float = 90.0, every_s: float = 3.0):
    """Call ``probe`` until ``done(result)``; raise naming ``what`` and the last result."""
    deadline = time.monotonic() + limit_s
    while True:
        result = probe()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {limit_s:.0f}s, last {result!r}")
        time.sleep(every_s)


def _post(ctx, url: str, body: bytes, *, sign: bool) -> tuple[int | None, str]:
    """(status, text) of one JSON POST, SigV4-signed when ``sign``; None when nothing answered."""
    headers = {"Content-Type": "application/json"}
    if sign:
        creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
        signed = AWSRequest(method="POST", url=url, data=body, headers=headers)
        SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
        headers = dict(signed.headers)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20, context=tls) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, f"no answer: {exc}"


def _drain(sqs, queue_url: str) -> list[str]:
    """Bodies of the messages one short receive returns, each deleted once read."""
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = []
    for msg in got.get("Messages", []):
        bodies.append(msg["Body"])
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An HTTP API route with AWS_IAM authorization answers 403 to an unsigned POST and its
    SQS-SendMessage integration sends nothing, while the same POST signed by the account lands.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-access-control-iam.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-iamq-"), tags=_TAG)[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-iamrole-")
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="send",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="send"), "NoSuchEntity"
        )
    )

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-iamapi-"), ProtocolType="HTTP", Tags=_TAG
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="SQS-SendMessage",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters={"QueueUrl": queue_url, "MessageBody": "$request.body"},
    )["IntegrationId"]
    agw.create_route(
        ApiId=api_id,
        RouteKey="POST /notes",
        Target=f"integrations/{integration_id}",
        AuthorizationType="AWS_IAM",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/notes"

    signed_note = {"note": ctx.unique_name("signed-")}
    _wait_for(
        lambda: _post(ctx, url, json.dumps(signed_note).encode(), sign=True),
        lambda r: r[0] == 200,
        what="a signed POST /notes answered 200",
    )
    started = time.monotonic()
    delivered = _wait_for(
        lambda: _drain(sqs, queue_url), lambda b: bool(b), what="the signed note queued"
    )
    latency = time.monotonic() - started
    assert [json.loads(b) for b in delivered] == [signed_note], (
        f"the queue held {delivered!r}, expected exactly the signed note {signed_note!r}"
    )

    unsigned_note = {"note": ctx.unique_name("unsigned-")}
    status, text = _post(ctx, url, json.dumps(unsigned_note).encode(), sign=False)
    assert (status, json.loads(text)) == (403, {"message": "Forbidden"}), (
        f"an unsigned POST to the AWS_IAM route answered {status!r}: {text[:300]!r}"
    )

    # Hold absence well past the time the signed note took to arrive.
    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    leaked: list[str] = []
    while time.monotonic() < deadline:
        leaked.extend(_drain(sqs, queue_url))
    assert leaked == [], f"the unsigned note reached the queue: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
