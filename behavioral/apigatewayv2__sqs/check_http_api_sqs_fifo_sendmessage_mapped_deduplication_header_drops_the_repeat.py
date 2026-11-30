"""http-api-sqs-fifo-sendmessage-mapped-deduplication-header-drops-the-repeat."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-sqs-fifo-sendmessage-mapped-deduplication-header-drops-the-repeat"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "sqs"]

_TAG = {"sim2real": "apigw-sqs-fifo-dedup"}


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


def _signed_post(ctx, url, body: str, headers: dict):
    """One SigV4-signed POST; returns (status, text)."""
    raw = body.encode()
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=raw, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=raw, headers=dict(req.headers), verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.text


def _warm_up(ctx, url, group, headers_for):
    """Send to a separate warm-up group until three answers in a row are 200, so the role is
    usable on every gateway host before the graded sends; at most 10 tries with backoff."""
    delay = 1.0
    streak = 0
    last = None
    for i in range(10):
        last = _signed_post(ctx, url, json.dumps({"warm": i}), headers_for(group, f"{group}-{i}"))
        streak = streak + 1 if last[0] == 200 else 0
        if streak == 3:
            return
        if ctx.time_left() < delay + 30:
            break
        time.sleep(delay if streak == 0 else 0.5)
        delay = min(delay * 2, 16.0) if streak == 0 else delay
    raise AssertionError(f"the FIFO send route never answered 200 three times running; last {last!r}")


def _next_in_group(ctx, sqs, queue_url, group):
    """Receive and delete messages until one of ``group`` arrives; return it."""
    deadline = time.monotonic() + min(60.0, ctx.time_left() - 30)
    while True:
        got = sqs.receive_message(
            QueueUrl=queue_url,
            MaxNumberOfMessages=1,
            WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageGroupId", "MessageDeduplicationId"],
        )
        for m in got.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            if m.get("Attributes", {}).get("MessageGroupId") == group:
                return m
        if time.monotonic() > deadline:
            raise AssertionError(f"no further message of group {group!r} arrived on the FIFO queue")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A FIFO SQS-SendMessage route that maps group and deduplication ids from request headers
    accepts a repeat of a deduplication id but never delivers it: the group yields only the first
    body and the later distinct one, in send order, each carrying the mapped ids."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")
    marker = ctx.unique_name("sim2real-xsvc-fifo-")

    queue_name = ctx.unique_name("sim2real-xsvc-fq-")[:70] + ".fifo"
    queue_url = sqs.create_queue(
        QueueName=queue_name, Attributes={"FifoQueue": "true"}, tags=_TAG
    )["QueueUrl"]
    ctx.on_cleanup(
        _gone(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-fifo-role-")[:64]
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
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="fifo-send",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
            }
        ),
    )

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-fifoapi-"), ProtocolType="HTTP", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_gone(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integ = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="SQS-SendMessage",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters={
            "QueueUrl": queue_url,
            "MessageBody": "$request.body",
            "MessageGroupId": "$request.header.x-order-group",
            "MessageDeduplicationId": "$request.header.x-order-dedup",
        },
    )["IntegrationId"]
    agw.create_route(
        ApiId=api_id,
        RouteKey="POST /orders",
        Target=f"integrations/{integ}",
        AuthorizationType="AWS_IAM",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/orders"

    group = f"{marker}-g"
    sends = [
        (f"{marker}-d1", json.dumps({"order": 1, "m": marker})),
        (f"{marker}-d1", json.dumps({"order": 2, "m": marker})),
        (f"{marker}-d2", json.dumps({"order": 3, "m": marker})),
    ]

    def hdrs(grp, dedup):
        return {"Content-Type": "application/json", "x-order-group": grp, "x-order-dedup": dedup}

    _warm_up(ctx, url, f"{marker}-warm", hdrs)
    for dedup, body in sends:
        status, text = _signed_post(ctx, url, body, hdrs(group, dedup))
        assert status == 200, f"a FIFO send with dedup id {dedup!r} must be accepted, got {status}: {text!r}"

    first = _next_in_group(ctx, sqs, queue_url, group)
    second = _next_in_group(ctx, sqs, queue_url, group)
    got = [first["Body"], second["Body"]]
    # FIFO order within one group: had the repeat been delivered it would sit between these two.
    assert got == [sends[0][1], sends[2][1]], (
        f"the group must deliver the first body then the distinct third one, got {got!r}"
    )
    for msg, dedup in ((first, sends[0][0]), (second, sends[2][0])):
        attrs = msg.get("Attributes", {})
        assert (attrs.get("MessageGroupId"), attrs.get("MessageDeduplicationId")) == (group, dedup), (
            f"the message must carry the header-mapped ids {(group, dedup)!r}, got {attrs!r}"
        )
    tail = []
    while True:
        got = sqs.receive_message(
            QueueUrl=queue_url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", [])
        if not got:
            break
        for m in got:
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            if m.get("Attributes", {}).get("MessageGroupId") == group:
                tail.append(m["Body"])
    assert tail == [], f"nothing of the order group may follow the two deliveries, got {tail!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
