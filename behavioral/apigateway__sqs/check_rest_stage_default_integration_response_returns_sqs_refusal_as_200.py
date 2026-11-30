"""rest-stage-default-integration-response-returns-sqs-refusal-as-200."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-stage-default-integration-response-returns-sqs-refusal-as-200"
GROUP = "error-propagation"
SERVICES = ["apigateway", "sqs"]

# The template sends a group only when x-partition is present, so its absence makes SQS refuse.
_FORM = (
    "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
    "#if($input.params('x-partition') != '')"
    "&MessageGroupId=$util.urlEncode($input.params('x-partition'))#end"
)


def _undo(fn, *not_found: str):
    """Run ``fn`` at teardown, raising unless the failure is one of ``not_found``."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _context(ctx):
    import ssl

    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _call(ctx, url: str, body: str, headers: dict) -> tuple[int, str]:
    """Send ``body`` to the IAM-authorized stage method; return status and text."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "the check received no signing credentials"
    raw = body.encode()
    to_sign = AWSRequest(method="POST", url=url, data=raw,
                         headers={"Content-Type": "application/json", **headers})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(to_sign)
    request = urllib.request.Request(url, data=raw, method="POST",
                                     headers=dict(to_sign.headers.items()))
    try:
        with urllib.request.urlopen(request, timeout=30, context=_context(ctx)) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With only a default integration response, SQS's 400 for a FIFO send lacking a group id
    reaches the caller as a 200 carrying SQS's error body, and the queue holds only the grouped send.

    Reference: https://docs.aws.amazon.com/help-panel/apigateway/latest/console/rest-http-status-regex.html
    """
    agw, sqs, iam = ctx.client("apigateway"), ctx.client("sqs"), ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-dflt-")
    queue_name = f"{name}.fifo"

    queue_url = sqs.create_queue(
        QueueName=queue_name, tags={"sim2real": name},
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=queue_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))

    arn = iam.create_role(
        RoleName=name, Tags=[{"Key": "sim2real", "Value": name}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="produce", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage",
            "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{queue_name}"}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="produce"),
                         "NoSuchEntity"))

    rest = agw.create_rest_api(name=name, endpointConfiguration={"types": ["REGIONAL"]},
                               tags={"sim2real": name})["id"]
    ctx.on_cleanup(_undo(lambda: agw.delete_rest_api(restApiId=rest), "NotFoundException"))
    root = next(r["id"] for r in agw.get_resources(restApiId=rest)["items"] if r["path"] == "/")
    events = agw.create_resource(restApiId=rest, parentId=root, pathPart="events")["id"]
    agw.put_method(restApiId=rest, resourceId=events, httpMethod="POST",
                   authorizationType="AWS_IAM")
    agw.put_integration(
        restApiId=rest, resourceId=events, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", credentials=arn, passthroughBehavior="NEVER",
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue_name}",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"},
        requestTemplates={"application/json": _FORM},
    )
    agw.put_method_response(restApiId=rest, resourceId=events, httpMethod="POST",
                            statusCode="200")
    agw.put_integration_response(restApiId=rest, resourceId=events, httpMethod="POST",
                                 statusCode="200", selectionPattern="")
    agw.create_deployment(restApiId=rest, stageName="edge")
    ctx.on_cleanup(_undo(lambda: agw.delete_stage(restApiId=rest, stageName="edge"),
                         "NotFoundException"))
    url = f"{ctx.api_url(rest, 'edge')}/events"

    # The grouped send first, retried while the new role and deployment become usable.
    status, text = 0, ""
    for attempt in range(10):
        status, text = _call(ctx, url, "evt-grouped", {"x-partition": "p1"})
        if status == 200 and "SendMessageResponse" in text:
            break
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    sent = json.loads(text) if status == 200 else {}
    assert "SendMessageResponse" in sent, f"the grouped send answered {status}: {text[:300]!r}"

    status, text = _call(ctx, url, "evt-ungrouped", {})
    assert status == 200, (
        f"the ungrouped send answered {status}; with no matching pattern the default 200 applies"
    )
    error = json.loads(text).get("Error", {})
    got = (error.get("Code"), error.get("Message"))
    assert got == ("MissingParameter", "The request must contain the parameter MessageGroupId."), (
        f"the 200 body carried {got!r}, expected SQS's refusal passed through"
    )

    received: list[str] = []
    deadline = time.monotonic() + 45
    while not received and time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=2).get("Messages", []):
            received.append(m["Body"])
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    late = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=3)
    received += [m["Body"] for m in late.get("Messages", [])]
    assert received == ["evt-grouped"], (
        f"the queue delivered {received!r}; only the grouped send was accepted by SQS"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
