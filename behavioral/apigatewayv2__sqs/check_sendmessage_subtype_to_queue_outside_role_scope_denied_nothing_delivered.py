"""sendmessage-subtype-to-queue-outside-role-scope-denied-nothing-delivered."""
from __future__ import annotations

import json
import re
import time
import uuid
import xml.etree.ElementTree as ET

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sendmessage-subtype-to-queue-outside-role-scope-denied-nothing-delivered"
GROUP = "service-integration"
SERVICES = ["apigatewayv2", "sqs"]


def _masked(value, *ids: str) -> str:
    """``value`` for a failure message, with ARNs and the given identifiers reduced to shapes."""
    text = re.sub(r"arn:[^\s'\"]+", "<arn>", str(value))
    for ident in ids:
        if ident:
            text = text.replace(ident, "<id>")
    return text


def _teardown(undo, *not_found: str):
    """A cleanup that returns only on the resource's own not-found codes."""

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


def _send_policy(*queue_arns: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                       "Resource": list(queue_arns)}],
    })


def _signed_post(ctx, url: str, payload: dict) -> tuple[int, str]:
    """One SigV4-signed POST; (status, body text), an HTTP error status included."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    data = json.dumps(payload).encode()
    req = AWSRequest(method="POST", url=url, data=data,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=data, headers=dict(req.headers), timeout=30,
                         verify=ctx.http_verify)
    return resp.status_code, resp.text


def _post_until_accepted(ctx, url: str, payload: dict) -> str:
    """POST until the stage relays a send: a new route and role take effect eventually."""
    pause = 2.0
    status, text = 0, ""
    for _ in range(10):
        status, text = _signed_post(ctx, url, payload)
        if status == 200:
            return text
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    raise AssertionError(f"the stage never relayed the send: last answer {status} {_masked(text)}")


def _sqs_error(text: str) -> tuple[str, str, str]:
    """(Type, Code, Message) of the SQS query-protocol error document the stage relayed."""
    err = ET.fromstring(text).find("{http://queue.amazonaws.com/doc/2012-11-05/}Error")
    assert err is not None, f"the refusal body is not an SQS error document: {_masked(text)}"
    ns = "{http://queue.amazonaws.com/doc/2012-11-05/}"
    return tuple(err.findtext(f"{ns}{field}") for field in ("Type", "Code", "Message"))


def _bodies(sqs, queue_url: str) -> list[str]:
    msgs = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


def _latency(observe, *, budget_s: float = 120.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the granted queue received nothing in {budget_s}s")
        time.sleep(1)


def _absent_for(observe, latency_s: float) -> list:
    """Everything ``observe()`` returned over max(10 s, 3 x the granted queue's latency)."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """An SQS-SendMessage route whose credentials role allows one queue delivers there, but a
    QueueUrl the caller maps to another queue is refused and nothing reaches that queue.
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    agw = ctx.client("apigatewayv2")

    queues = {}
    for slot in ("allowed", "outside"):
        q_url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-{slot}-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=q_url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        q_arn = sqs.get_queue_attributes(QueueUrl=q_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        queues[slot] = (q_url, q_arn)

    role = ctx.unique_name("sim2real-xsvc-agwsend-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="send",
                        PolicyDocument=_send_policy(queues["allowed"][1]))

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-notes-"), ProtocolType="HTTP",
                         Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integration_id = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationSubtype="SQS-SendMessage",
        PayloadFormatVersion="1.0", CredentialsArn=role_arn,
        RequestParameters={"QueueUrl": "$request.body.queue", "MessageBody": "$request.body.note"},
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="POST /notes", AuthorizationType="AWS_IAM",
                     Target=f"integrations/{integration_id}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/notes"

    allowed_url, _ = queues["allowed"]
    outside_url, outside_arn = queues["outside"]

    first_note = uuid.uuid4().hex
    _post_until_accepted(ctx, url, {"queue": allowed_url, "note": first_note})
    latency, got = _latency(lambda: _bodies(sqs, allowed_url))
    assert got == [first_note], f"the allowed queue received {got!r}, expected one copy of the note"

    blocked_note = uuid.uuid4().hex
    status, text = _signed_post(ctx, url, {"queue": outside_url, "note": blocked_note})
    kind, code, message = _sqs_error(text)
    # The stage assumes the credentials role under a session name it mints per request.
    session = message.split(f":assumed-role/{role}/", 1)[-1].split(" ", 1)[0]
    assert session.isdigit(), f"the denied principal's session name has shape {_masked(message)}"
    partition = role_arn.split(":")[1]
    expected = (
        403, "Sender", "AccessDenied",
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session} is not "
        f"authorized to perform: sqs:sendmessage on resource: {outside_arn} because no "
        "identity-based policy allows the sqs:sendmessage action",
    )
    assert (status, kind, code, message) == expected, (
        f"the relayed SQS refusal was {_masked((status, kind, code, message))}, "
        f"expected {_masked(expected)}"
    )
    seen = _absent_for(lambda: _bodies(sqs, outside_url), latency)
    assert seen == [], f"{len(seen)} message(s) reached the queue outside the role's scope"
    depth = sqs.get_queue_attributes(QueueUrl=outside_url,
                                     AttributeNames=["ApproximateNumberOfMessages"])
    assert depth["Attributes"]["ApproximateNumberOfMessages"] == "0", (
        f"the outside queue reports depth {depth['Attributes']['ApproximateNumberOfMessages']!r}"
    )

    iam.put_role_policy(RoleName=role, PolicyName="send",
                        PolicyDocument=_send_policy(queues["allowed"][1], outside_arn))
    granted_note = uuid.uuid4().hex
    _post_until_accepted(ctx, url, {"queue": outside_url, "note": granted_note})
    _, got = _latency(lambda: _bodies(sqs, outside_url))
    assert got == [granted_note], f"once granted the queue received {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
