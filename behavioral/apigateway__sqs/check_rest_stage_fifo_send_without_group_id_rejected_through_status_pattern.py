"""rest-stage-fifo-send-without-group-id-rejected-through-status-pattern."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-stage-fifo-send-without-group-id-rejected-through-status-pattern"
GROUP = "error-propagation"
SERVICES = ["apigateway", "sqs"]

# MessageGroupId is sent only when the caller supplies the x-lane header.
_TEMPLATE = (
    "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"
    "#set($lane = $input.params('x-lane'))"
    "#if($lane != '')&MessageGroupId=$util.urlEncode($lane)#end"
)


def _swallow_gone(undo, *codes: str):
    """Teardown wrapper: re-raise everything but the resource's own not-found ``codes``."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _do


def _ssl_context(ctx):
    import ssl

    v = ctx.http_verify
    if v is False:
        return ssl._create_unverified_context()  # noqa: S323
    return ssl.create_default_context(cafile=v if isinstance(v, str) else None)


def _signed_post(ctx, url: str, body: str, extra: dict) -> tuple[int, str]:
    """(status, text) of a SigV4-signed execute-api POST of ``body``."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "no signing credentials were handed to the check"
    payload = body.encode()
    aws_req = AWSRequest(method="POST", url=url, data=payload,
                         headers={"Content-Type": "application/json", **extra})
    SigV4Auth(Credentials(akid, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(aws_req)
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers=dict(aws_req.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _collect(sqs, queue_url: str, count: int, budget_s: float) -> list[str]:
    """Bodies received (and deleted) until ``count`` arrived, plus whatever a final poll finds."""
    bodies: list[str] = []
    deadline = time.monotonic() + budget_s
    while len(bodies) < count and time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=2).get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    tail = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=3)
    return bodies + [m["Body"] for m in tail.get("Messages", [])]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """SQS's MissingParameter refusal of a FIFO send with no group id reaches the caller as a 400
    through a 4\\d{2} integration response, nothing is enqueued, and the same body with a group lands.

    Reference: https://docs.aws.amazon.com/help-panel/apigateway/latest/console/rest-http-status-regex.html
    """
    agw, sqs, iam = ctx.client("apigateway"), ctx.client("sqs"), ctx.client("iam")
    tag = ctx.unique_name("sim2real-xsvc-lane-")
    queue_name = f"{tag}.fifo"

    queue_url = sqs.create_queue(
        QueueName=queue_name, tags={"sim2real": tag},
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
    )["QueueUrl"]
    ctx.on_cleanup(_swallow_gone(lambda: sqs.delete_queue(QueueUrl=queue_url),
                                 "AWS.SimpleQueueService.NonExistentQueue"))

    role_arn = iam.create_role(
        RoleName=tag, Tags=[{"Key": "sim2real", "Value": tag}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "apigateway.amazonaws.com"}}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_gone(lambda: iam.delete_role(RoleName=tag), "NoSuchEntity"))
    iam.put_role_policy(RoleName=tag, PolicyName="enqueue", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage",
            "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{queue_name}"}]}))
    ctx.on_cleanup(_swallow_gone(
        lambda: iam.delete_role_policy(RoleName=tag, PolicyName="enqueue"), "NoSuchEntity"))

    api = agw.create_rest_api(name=tag, endpointConfiguration={"types": ["REGIONAL"]},
                              tags={"sim2real": tag})["id"]
    ctx.on_cleanup(_swallow_gone(lambda: agw.delete_rest_api(restApiId=api), "NotFoundException"))
    root = next(r["id"] for r in agw.get_resources(restApiId=api)["items"] if r["path"] == "/")
    jobs = agw.create_resource(restApiId=api, parentId=root, pathPart="jobs")["id"]
    agw.put_method(restApiId=api, resourceId=jobs, httpMethod="POST", authorizationType="AWS_IAM")
    agw.put_integration(
        restApiId=api, resourceId=jobs, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", credentials=role_arn, passthroughBehavior="NEVER",
        uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue_name}",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"},
        requestTemplates={"application/json": _TEMPLATE},
    )
    for code in ("200", "400"):
        agw.put_method_response(restApiId=api, resourceId=jobs, httpMethod="POST", statusCode=code)
    agw.put_integration_response(restApiId=api, resourceId=jobs, httpMethod="POST",
                                 statusCode="200", selectionPattern="")
    agw.put_integration_response(restApiId=api, resourceId=jobs, httpMethod="POST",
                                 statusCode="400", selectionPattern=r"4\d{2}")
    agw.create_deployment(restApiId=api, stageName="prod")
    ctx.on_cleanup(_swallow_gone(lambda: agw.delete_stage(restApiId=api, stageName="prod"),
                                 "NotFoundException"))
    url = f"{ctx.api_url(api, 'prod')}/jobs"

    # Positive control, retried while the new role and deployment become usable.
    status, text = 0, ""
    for attempt in range(10):
        status, text = _signed_post(ctx, url, "job-control", {"x-lane": "batch"})
        if status == 200:
            break
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    assert status == 200, f"the control send with a group answered {status}: {text[:300]!r}"

    status, text = _signed_post(ctx, url, "job-orphan", {})
    assert status == 400, f"the send without a group answered {status}, expected 400: {text[:300]!r}"
    err = json.loads(text).get("Error", {})
    got = (err.get("Code"), err.get("Message"))
    assert got == ("MissingParameter", "The request must contain the parameter MessageGroupId."), (
        f"the 400 body carried {got!r}"
    )

    status, text = _signed_post(ctx, url, "job-orphan", {"x-lane": "batch"})
    assert status == 200, f"the same body with a group answered {status}: {text[:300]!r}"

    left = ctx.time_left()
    bodies = _collect(sqs, queue_url, 2, 60 if left is None else max(10.0, min(60, left - 60)))
    assert bodies == ["job-control", "job-orphan"], (
        f"the queue delivered {bodies!r}; the refused send must add nothing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
