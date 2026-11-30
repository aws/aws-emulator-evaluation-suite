"""stage-fifo-send-without-group-id-rejected-as-400-nothing-enqueued."""
from __future__ import annotations

import hashlib
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-fifo-send-without-group-id-rejected-as-400-nothing-enqueued"
GROUP = "integration"
SERVICES = ["apigateway", "sqs"]

_STAGE = "v1"
_GROUP_HEADER = "x-order-group"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _cleanup_call(fn, *missing: str):
    """Run ``fn`` at cleanup; any error but the listed not-found codes propagates."""
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, creds, url: str, text: str, group: str | None):
    """POST ``text`` signed for execute-api, with the group header when given; (status, body)."""
    headers = {"Content-Type": "text/plain"}
    if group is not None:
        headers[_GROUP_HEADER] = group
    data = text.encode()
    signed = AWSRequest(method="POST", url=url, data=data, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data, method="POST", headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _strip(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _sqs_error(text: str):
    """(Type, Code, Message) of an SQS ErrorResponse document, or None when it is not one."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    if _strip(root.tag) != "ErrorResponse":
        return None
    fields = {_strip(e.tag): (e.text or "") for e in root.iter()}
    return fields.get("Type"), fields.get("Code"), fields.get("Message")


def _sent(text: str):
    """(MessageId, MD5OfMessageBody) of a SendMessageResponse document, or None."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    if _strip(root.tag) != "SendMessageResponse":
        return None
    fields = {_strip(e.tag): (e.text or "") for e in root.iter()}
    return fields.get("MessageId"), fields.get("MD5OfMessageBody")


def _drain(sqs, url: str) -> list:
    """Every message the queue hands out over three empty long polls, deleted as read."""
    got, empty = [], 0
    while empty < 3:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                    MessageSystemAttributeNames=["MessageGroupId"]).get(
                                        "Messages", [])
        if not batch:
            empty += 1
            continue
        empty = 0
        for m in batch:
            got.append((m["MessageId"], m["Body"], m["Attributes"]["MessageGroupId"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage SendMessage to a FIFO queue without MessageGroupId is refused and enqueues nothing.

    SQS's 400 MissingParameter maps to the stage's 400; the same request with a group is delivered.
    """
    apigw, sqs, iam = ctx.client("apigateway"), ctx.client("sqs"), ctx.client("iam")
    name = ctx.unique_name("sim2real-fifogrp-")
    queue_name = f"{name}.fifo"

    queue_url = sqs.create_queue(
        QueueName=queue_name, tags={"sim2real": name},
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"})["QueueUrl"]
    ctx.on_cleanup(_cleanup_call(lambda: sqs.delete_queue(QueueUrl=queue_url),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role_arn = iam.create_role(
        RoleName=name, Tags=[{"Key": "sim2real", "Value": name}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_cleanup_call(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))
    ctx.on_cleanup(_cleanup_call(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                                 "NoSuchEntity"))

    api = apigw.create_rest_api(name=name, endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": name})["id"]
    ctx.on_cleanup(_cleanup_call(lambda: apigw.delete_rest_api(restApiId=api),
                                 "NotFoundException"))
    root = [r["id"] for r in apigw.get_resources(restApiId=api)["items"] if r["path"] == "/"][0]
    res = apigw.create_resource(restApiId=api, parentId=root, pathPart="orders")["id"]
    apigw.put_method(restApiId=api, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM",
                     requestParameters={f"method.request.header.{_GROUP_HEADER}": False})
    template = (
        f"#set($g = $input.params('{_GROUP_HEADER}'))"
        "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
        '#if($g != "")&MessageGroupId=$util.urlEncode($g)#end'
    )
    apigw.put_integration(
        restApiId=api, resourceId=res, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", credentials=role_arn,
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue_name}",
        passthroughBehavior="NEVER",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"},
        requestTemplates={"text/plain": template})
    for code in ("200", "400"):
        apigw.put_method_response(restApiId=api, resourceId=res, httpMethod="POST",
                                  statusCode=code)
    apigw.put_integration_response(restApiId=api, resourceId=res, httpMethod="POST",
                                   statusCode="200")
    apigw.put_integration_response(restApiId=api, resourceId=res, httpMethod="POST",
                                   statusCode="400", selectionPattern="400")
    apigw.create_deployment(restApiId=api, stageName=_STAGE)

    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"), (
        "the runner handed no credentials to sign stage requests with")
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    url = f"{ctx.api_url(api, _STAGE)}/orders"

    # The deployment and the role settle asynchronously: resend until the queue itself answers.
    refused_text = ctx.unique_name("ungrouped-")
    status, body = 0, ""
    for attempt in range(10):
        status, body = _post(ctx, creds, url, refused_text, None)
        if status == 400:
            break
        time.sleep(min(2 * 2 ** attempt, 20))
    assert status == 400, f"ungrouped send answered {status} {body[:300]!r}, expected 400"
    err = _sqs_error(body)
    want = ("Sender", "MissingParameter", "The request must contain the parameter MessageGroupId.")
    assert err == want, f"the stage's 400 carried {err!r}, expected {want!r}"

    control_text = ctx.unique_name("grouped-")
    sent = None
    for attempt in range(10):
        c_status, c_body = _post(ctx, creds, url, control_text, "g1")
        sent = _sent(c_body) if c_status == 200 else None
        if sent:
            break
        time.sleep(min(2 * 2 ** attempt, 20))
    assert sent, f"grouped send answered {c_status} {c_body[:300]!r}, expected a SendMessageResult"
    assert _UUID.match(sent[0] or ""), f"SendMessageResult MessageId is not a UUID: {sent[0]!r}"
    md5 = hashlib.md5(control_text.encode()).hexdigest()
    assert sent[1] == md5, f"SendMessageResult MD5 {sent[1]!r}, expected {md5!r}"

    seen = _drain(sqs, queue_url)
    assert seen == [(sent[0], control_text, "g1")], (
        f"queue held {len(seen)} message(s) {[s[1:] for s in seen]!r}; expected only the grouped one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
