"""header-mapped-to-message-attribute-reaches-consumer."""
from __future__ import annotations

import hashlib
import json
import struct
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "header-mapped-to-message-attribute-reaches-consumer"
GROUP = "service-integration"
SERVICES = ["apigateway", "sqs"]

_SEND_TEMPLATE = (
    "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
    "&MessageAttribute.1.Name=batch"
    "&MessageAttribute.1.Value.DataType=String"
    "&MessageAttribute.1.Value.StringValue=$util.urlEncode($input.params('x-batch'))"
)

_REPLY_TEMPLATE = (
    '{"id": "$input.path(\'$.SendMessageResponse.SendMessageResult.MessageId\')", '
    '"attrs_md5": '
    '"$input.path(\'$.SendMessageResponse.SendMessageResult.MD5OfMessageAttributes\')"}'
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


def _attrs_md5(attrs):
    """SQS's MD5 of message attributes: per name in order, length-prefixed name, type, value."""
    digest = hashlib.md5()
    for name in sorted(attrs):
        data_type, value = attrs[name]
        for part in (name.encode(), data_type.encode()):
            digest.update(struct.pack(">I", len(part)) + part)
        raw = value.encode()
        digest.update(b"\x01" + struct.pack(">I", len(raw)) + raw)
    return digest.hexdigest()


def _signed_post(ctx, url, body, extra):
    """A SigV4 (execute-api) POST as the run's caller; returns (status, text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "the run exposes no caller keys to sign with"
    req = AWSRequest(method="POST", url=url, data=body,
                     headers={"Content-Type": "application/json", **extra})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=body, headers=dict(req.headers.items()),
                         verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.text


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A method request header mapped by the integration template into a SendMessage attribute
    reaches the consumer with its exact value, and the MD5 of attributes the stage reports
    matches both the consumer's and one recomputed from the header."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    queue = ctx.unique_name("sim2real-xsvc-batches-")
    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_discard(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                            "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-attr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_discard(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="send-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-batches-api-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    batches = ag.create_resource(restApiId=api_id, parentId=root, pathPart="batches")["id"]
    ag.put_method(restApiId=api_id, resourceId=batches, httpMethod="POST",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.header.x-batch": True})
    ag.put_integration(
        restApiId=api_id, resourceId=batches, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue}",
        credentials=role_arn, passthroughBehavior="NEVER",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"},
        requestTemplates={"application/json": _SEND_TEMPLATE})
    ag.put_method_response(restApiId=api_id, resourceId=batches, httpMethod="POST",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=batches, httpMethod="POST",
                                statusCode="200",
                                responseTemplates={"application/json": _REPLY_TEMPLATE})
    ag.create_deployment(restApiId=api_id, stageName="v1")
    url = f"{ctx.api_url(api_id, 'v1')}/batches"

    # A new integration role's credentials can work and then fail again while IAM
    # propagates, so warm-up sends must be accepted three times in a row first.
    deadline, pause, streak = time.monotonic() + 240, 1.0, 0
    while True:
        warm = json.dumps({"warm": ctx.unique_name("w-")}).encode()
        try:
            last = _signed_post(ctx, url, warm, {"x-batch": "warm-up"})
        except requests.RequestException as exc:
            last = (None, repr(exc))
        streak = streak + 1 if last[0] == 200 else 0
        if streak == 3:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the send route never settled on 200; last answer {last!r}")
        if streak == 0:
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        else:
            time.sleep(2)

    # Form delimiters and '+'/'%' must survive the template's URL encoding.
    tag_value = f"{ctx.unique_name('b-')} a&b=c+d 50%"
    body = json.dumps({"rows": 3, "tag": "attribute travels beside the body"}).encode()
    status, text = _signed_post(ctx, url, body, {"x-batch": tag_value})
    assert status == 200, f"the send answered {status}: {text[:300]!r}"
    reply = json.loads(text)
    expected_md5 = _attrs_md5({"batch": ("String", tag_value)})
    assert reply["attrs_md5"] == expected_md5, (
        f"the stage reported attribute MD5 {reply['attrs_md5']!r}, recomputed {expected_md5!r}")

    matches = []
    for _ in range(12):
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                  MessageAttributeNames=["All"]).get("Messages", [])
        for m in got:
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            if m["MessageId"] == reply["id"]:
                matches.append(m)
        if matches:
            break
    assert len(matches) == 1, (
        f"the consumer saw {len(matches)} message(s) with the id the stage reported")
    msg = matches[0]

    attrs = msg.get("MessageAttributes", {})
    assert set(attrs) == {"batch"}, f"the consumer saw attributes {sorted(attrs)!r}"
    seen = (attrs["batch"]["DataType"], attrs["batch"]["StringValue"])
    assert seen == ("String", tag_value), (
        f"the header reached the consumer as {seen!r}, expected ('String', {tag_value!r})")
    assert (msg["MessageId"], msg["MD5OfMessageAttributes"], msg["Body"]) == (
        reply["id"], expected_md5, body.decode()), (
        f"the consumer's message does not match what the stage reported: {msg!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
