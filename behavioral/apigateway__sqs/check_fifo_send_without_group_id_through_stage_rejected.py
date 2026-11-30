"""fifo-send-without-group-id-through-stage-rejected."""
from __future__ import annotations

import json
import time
import urllib.parse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-send-without-group-id-through-stage-rejected"
GROUP = "service-integration"
SERVICES = ["apigateway", "sqs"]

# The group id is appended only when the caller passes ?group=..., so the refused request
# differs from its control by that one parameter.
_SEND_TEMPLATE = (
    "#set($g = $input.params('group'))"
    "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
    '#if($g != "")&MessageGroupId=$util.urlEncode($g)#end'
)


def _discard(undo, *gone_codes):
    """Cleanup callable: undo() may only fail with one of the resource's not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_api(ag, api_id):
    """DeleteRestApi is throttled per account; back off a bounded number of times."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(30, 4 * 2**attempt))


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _signed_post(ctx, url, body):
    """A SigV4 (execute-api) POST as the run's caller; returns (status, text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "the run exposes no caller keys to sign with"
    req = AWSRequest(method="POST", url=url, data=body,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=body, headers=dict(req.headers.items()),
                         verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.text


def _drain(sqs, url):
    """Every message the queue hands out over a few short receives, each deleted once read."""
    seen = []
    for _ in range(4):
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                  AttributeNames=["MessageGroupId"]).get("Messages", [])
        for msg in got:
            seen.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A SendMessage integration to a FIFO queue that omits MessageGroupId is refused by SQS and
    surfaced through the stage as a 400 MissingParameter; the queue then holds only the
    control message sent with a group id through the same route."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    queue = ctx.unique_name("sim2real-xsvc-orders-") + ".fifo"
    queue_url = sqs.create_queue(QueueName=queue,
                                 Attributes={"FifoQueue": "true",
                                             "ContentBasedDeduplication": "true"},
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_discard(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                            "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-send-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_discard(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="send-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-orders-api-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    send = ag.create_resource(restApiId=api_id, parentId=root, pathPart="orders")["id"]
    ag.put_method(restApiId=api_id, resourceId=send, httpMethod="POST",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.querystring.group": False})
    ag.put_integration(
        restApiId=api_id, resourceId=send, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue}",
        credentials=role_arn, passthroughBehavior="NEVER",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"},
        requestTemplates={"application/json": _SEND_TEMPLATE})
    for status in ("200", "400"):
        ag.put_method_response(restApiId=api_id, resourceId=send, httpMethod="POST",
                               statusCode=status)
    ag.put_integration_response(restApiId=api_id, resourceId=send, httpMethod="POST",
                                statusCode="200")
    # Matched against SQS's own status code for an AWS service integration.
    ag.put_integration_response(restApiId=api_id, resourceId=send, httpMethod="POST",
                                statusCode="400", selectionPattern="4\\d{2}")
    ag.create_deployment(restApiId=api_id, stageName="v1")
    url = f"{ctx.api_url(api_id, 'v1')}/orders"

    group = ctx.unique_name("grp-")
    control_body = json.dumps({"order": group, "step": "control"}).encode()
    grouped = f"{url}?{urllib.parse.urlencode({'group': group})}"
    # A new integration role's credentials can work and then fail again while IAM
    # propagates, so the control must be accepted three times in a row; content-based
    # deduplication collapses every repeat of this identical body into one message.
    deadline, pause, streak = time.monotonic() + 240, 1.0, 0
    while True:
        try:
            last = _signed_post(ctx, grouped, control_body)
        except requests.RequestException as exc:
            last = (None, repr(exc))
        streak = streak + 1 if last[0] == 200 else 0
        if streak == 3:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the grouped send never settled on 200; last answer {last!r}")
        if streak == 0:
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        else:
            time.sleep(2)

    status, text = _signed_post(ctx, url, json.dumps({"order": group, "step": "bare"}).encode())
    assert status == 400, f"a send with no group id answered {status}: {text[:300]!r}"
    error = json.loads(text)["Error"]
    got = (error["Code"], error["Message"])
    assert got == ("MissingParameter",
                   "The request must contain the parameter MessageGroupId."), (
        f"SQS's refusal reached the caller as {got!r}")

    seen = _drain(sqs, queue_url)
    bodies = [(m["Body"], m["Attributes"].get("MessageGroupId")) for m in seen]
    assert bodies == [(control_body.decode(), group)], (
        f"the queue handed out {bodies!r}, expected only the grouped control message")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
