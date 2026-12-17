"""websocket-aws-integration-template-renders-the-frame-into-an-sqs-message."""
from __future__ import annotations

import io
import json
from collections import Counter
import ssl
import time
import urllib.parse
import zipfile

import websocket
from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-aws-integration-template-renders-the-frame-into-an-sqs-message"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "sqs"]

_STAGE = "live"
_ROUTE_KEY = "enqueue"
_HANDLER = "def handler(event, context):\n    return {\"statusCode\": 200}\n"


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })
# The SQS query API takes a form body; the template renders the route key and one frame field.
_FORM = ("Action=SendMessage&MessageBody="
         "$util.urlEncode(\"$context.routeKey|$input.path('$.note')\")")
_NOT_FOUND_API = "NotFoundException"
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_NO_ENTITY = "NoSuchEntity"
_NO_FUNCTION = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """CreateFunction, retried (bounded) while the new execution role is not yet assumable."""
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 60})
    return arn


def _ssl_options(verify) -> dict:
    """websocket-client TLS settings matching ``ctx.http_verify``."""
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    options = {"cert_reqs": ssl.CERT_REQUIRED}
    if isinstance(verify, str):
        options["ca_certs"] = verify
    return options


def _signed(ctx, url: str) -> str:
    """``url`` with a SigV4 execute-api query signature for the handshake GET."""
    parts = urllib.parse.urlsplit(url)
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    https = urllib.parse.urlunsplit(("https", parts.netloc, parts.path or "/", "", ""))
    request = AWSRequest(method="GET", url=https)
    SigV4QueryAuth(creds, "execute-api", ctx.region, expires=300).add_auth(request)
    signed_query = urllib.parse.urlsplit(request.url).query
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, signed_query, ""))


def _open(ctx, url: str):
    """A signed socket; a 403 handshake while the new stage settles is retried, bounded."""
    last = None
    for attempt in range(8):
        try:
            return websocket.create_connection(_signed(ctx, url), timeout=20,
                                               sslopt=_ssl_options(ctx.http_verify))
        except websocket.WebSocketBadStatusException as exc:
            if exc.status_code != 403:
                raise
            last = exc
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the signed $connect was never upgraded: {last!r}")


def _bodies(sqs, url: str) -> list[str]:
    """Bodies of the messages one receive returns; each one is deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for msg in got.get("Messages", []):
        out.append(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _collect(sqs, url: str, want: set[str], budget_s: float) -> list[str]:
    """Bodies received until every one in ``want`` is seen or ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    seen: list[str] = []
    while not want <= set(seen) and time.monotonic() < deadline:
        seen.extend(_bodies(sqs, url))
    return seen


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "concern:eventing",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A WebSocket route with a non-proxy AWS integration sends each frame to SQS as the request
    template renders it: the route key and the frame's field, URL-encoded into the form body.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/websocket-api-data-transformations.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")

    queue = ctx.unique_name("sim2real-xsvc-wsq-")
    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), _NO_QUEUE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    partition = queue_arn.split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-wsq-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_trust("apigateway.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), _NO_ENTITY))
    iam.put_role_policy(RoleName=role, PolicyName="send-to-own-queue", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }))

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-wsq-api-"), ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action", Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), _NOT_FOUND_API))

    def _to_queue(template: str) -> str:
        return agw.create_integration(
            ApiId=api_id, IntegrationType="AWS", IntegrationMethod="POST",
            IntegrationUri=f"arn:{partition}:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue}",
            CredentialsArn=role_arn, PassthroughBehavior="NEVER",
            TemplateSelectionExpression="\\$default", RequestTemplates={"$default": template},
            RequestParameters={
                "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"
            },
        )["IntegrationId"]

    # $connect is answered by the check's own function; the frames go straight to SQS.
    lam = ctx.client("lambda")
    fn_role = ctx.unique_name("sim2real-xsvc-wsq-fn-")
    fn_role_arn = iam.create_role(
        RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, fn_role), _NO_ENTITY))
    fn = ctx.unique_name("sim2real-xsvc-wsq-fn-")
    fn_arn = _create_function(lam, fn, fn_role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), _NO_FUNCTION))
    lam.add_permission(
        FunctionName=fn, StatementId="own-api-connect", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/$connect",
    )
    on_connect = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationMethod="POST",
        IntegrationUri=fn_arn,
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="$connect", AuthorizationType="AWS_IAM",
                     Target=f"integrations/{on_connect}")
    to_sqs = _to_queue(_FORM)
    agw.create_route(ApiId=api_id, RouteKey=_ROUTE_KEY, Target=f"integrations/{to_sqs}")
    agw.create_stage(ApiId=api_id, StageName=_STAGE, Tags={"sim2real": CHECK})
    agw.create_deployment(ApiId=api_id, StageName=_STAGE)

    ws = _open(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    try:
        # The role's grant becomes usable some time after PutRolePolicy and a refused send is not
        # retried, so warm-up frames are resent (bounded) until one reaches the queue.
        warmed: list[str] = []
        for attempt in range(8):
            ws.send(json.dumps({"action": _ROUTE_KEY, "note": f"warm-{attempt}"}))
            warmed = _collect(sqs, queue_url, {f"{_ROUTE_KEY}|warm-{attempt}"}, 15.0)
            if warmed:
                break
        assert warmed, "no frame reached the queue through the granted role in 8 attempts"

        notes = [f"a b&c=d {ctx.unique_name('n')}", f"plus+percent% {ctx.unique_name('n')}"]
        for note in notes:
            ws.send(json.dumps({"action": _ROUTE_KEY, "note": note, "ignored": "not rendered"}))
        want = [f"{_ROUTE_KEY}|{note}" for note in notes]
        got = _collect(sqs, queue_url, set(want), 60.0)
        # A later control frame is the barrier: everything the graded frames rendered, including a
        # repeat or a stray message, has been read by the time the control frame arrives.
        control = ctx.unique_name("fence-")
        ws.send(json.dumps({"action": _ROUTE_KEY, "note": control}))
        fence = f"{_ROUTE_KEY}|{control}"
        tail = _collect(sqs, queue_url, {fence}, 60.0)
    finally:
        ws.close()

    assert fence in tail, "the control frame sent after the graded frames never reached the queue"
    # Only a warm-up frame may land after its own window; every other body is graded.
    warm = f"{_ROUTE_KEY}|warm-"
    graded = Counter(b for b in got + tail if not b.startswith(warm) and b != fence)
    assert graded == Counter(want), (
        f"the queue received {sorted(graded.items())!r}, expected each of {sorted(want)!r} once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
