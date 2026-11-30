"""aws-iam-route-invoke-policy-scoped-to-one-route-forbids-the-sibling-route."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-iam-route-invoke-policy-scoped-to-one-route-forbids-the-sibling-route"
GROUP = "authorization"
SERVICES = ["apigatewayv2", "iam", "sqs", "sts"]

_TAG = {"sim2real": CHECK}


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


def _invoke_policy(arns: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": arns}],
    })


def _caller_role(ctx, iam, prefix: str, arns: list[str]) -> str:
    """A role this account may assume whose only permission is execute-api:Invoke on ``arns``."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=_invoke_policy(arns))
    return arn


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


def _post_until_served(ctx, url: str, body: str, creds: Credentials) -> tuple[int, str]:
    """Retry a 403 while a just-written identity policy propagates; any other answer returns."""
    delay = 2.0
    for _ in range(10):
        status, text = _post(ctx, url, body, creds)
        if status != 403:
            return status, text
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    return status, text


def _bodies(sqs, queue_url: str) -> list[str]:
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for msg in got.get("Messages", []):
        out.append(msg["Body"])
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _wait_for(sqs, queue_url: str, body: str, budget_s: float) -> tuple[float, list[str]]:
    start = time.monotonic()
    seen: list[str] = []
    while True:
        seen.extend(_bodies(sqs, queue_url))
        if body in seen:
            return time.monotonic() - start, seen
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"message {body!r} never reached the queue; saw {seen!r}")
        time.sleep(1)


def _absent_for(observe, latency_s: float) -> list:
    window = max(10.0, 3.0 * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AWS_IAM route serves a caller whose identity policy names that route's execute-api ARN,
    answers 403 on a sibling route the policy omits without reaching its integration, while a twin
    caller whose policy also names the sibling is served there.
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sts = ctx.client("sts")
    apigw = ctx.client("apigatewayv2")

    queue = ctx.unique_name("sim2real-xsvc-scope-q-")
    queue_url = sqs.create_queue(QueueName=queue, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    sender = ctx.unique_name("sim2real-xsvc-scope-send-")
    sender_arn = iam.create_role(
        RoleName=sender,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, sender), "NoSuchEntity"))
    iam.put_role_policy(RoleName=sender, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }))

    api_id = apigw.create_api(Name=ctx.unique_name("sim2real-xsvc-scope-api-"),
                              ProtocolType="HTTP", Tags=_TAG)["ApiId"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))
    endpoint = apigw.get_api(ApiId=api_id)["ApiEndpoint"]

    integration = apigw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationSubtype="SQS-SendMessage",
        PayloadFormatVersion="1.0", CredentialsArn=sender_arn,
        RequestParameters={"QueueUrl": queue_url, "MessageBody": "$request.body"},
    )["IntegrationId"]
    for path in ("/alpha", "/beta"):
        apigw.create_route(ApiId=api_id, RouteKey=f"POST {path}", AuthorizationType="AWS_IAM",
                           Target=f"integrations/{integration}")
    apigw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)

    arn_base = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/$default/POST"
    scoped_arn = _caller_role(ctx, iam, "sim2real-xsvc-scope-one-", [f"{arn_base}/alpha"])
    twin_arn = _caller_role(ctx, iam, "sim2real-xsvc-scope-both-",
                            [f"{arn_base}/alpha", f"{arn_base}/beta"])
    scoped = _assume(sts, scoped_arn, "scoped-caller")
    twin = _assume(sts, twin_arn, "twin-caller")

    stage = ctx.stage_url(endpoint, "$default")
    token = ctx.unique_name("m-")

    status, text = _post_until_served(ctx, f"{stage}/alpha", f"alpha-{token}", scoped)
    assert status == 200, f"the route the policy names answered {status}: {text[:300]!r}"
    latency, _ = _wait_for(sqs, queue_url, f"alpha-{token}", 120)

    status, text = _post(ctx, f"{stage}/beta", f"beta-{token}", scoped)
    assert status == 403, (
        f"a route the caller's policy does not name must be refused with 403, got {status}: "
        f"{text[:300]!r}"
    )
    assert json.loads(text) == {"message": "Forbidden"}, f"the refusal body was {text[:300]!r}"
    leaked = _absent_for(lambda: _bodies(sqs, queue_url), latency)
    assert leaked == [], f"the refused request still reached the queue: {leaked!r}"

    status, text = _post_until_served(ctx, f"{stage}/beta", f"beta-twin-{token}", twin)
    assert status == 200, (
        f"the same route answered {status} to a caller whose policy names it: {text[:300]!r}"
    )
    _, seen = _wait_for(sqs, queue_url, f"beta-twin-{token}", 120)
    assert f"beta-{token}" not in seen, f"the refused body surfaced beside the twin's: {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
