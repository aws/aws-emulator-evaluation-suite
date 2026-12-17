"""websocket-two-way-frame-without-message-body-relays-the-sqs-refusal-rejected."""
from __future__ import annotations

import io
import json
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

CHECK = "websocket-two-way-frame-without-message-body-relays-the-sqs-refusal-rejected"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "sqs"]

_STAGE = "live"
_ROUTE_KEY = "post"
_HANDLER = "def handler(event, context):\n    return {\"statusCode\": 200}\n"


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })
# The SQS query API takes a form body; the template renders one frame field as the message.
_FORM = "Action=SendMessage&MessageBody=$util.urlEncode($input.path('$.note'))"
_REFUSAL = {"Code": "MissingParameter",
            "Message": "The request must contain the parameter MessageBody.", "Type": "Sender"}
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


def _messages(sqs, url: str, budget_s: float) -> list[dict]:
    """The messages of the first receive that finds any (deleted once read), else [] at the end."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        msgs = got.get("Messages", [])
        for msg in msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if msgs or time.monotonic() > deadline:
            return msgs


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A two-way WebSocket frame whose template renders an empty MessageBody gets SQS's
    MissingParameter refusal relayed and queues nothing, while frames with a note are queued.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-route-response.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")

    queue = ctx.unique_name("sim2real-xsvc-ws2w-")
    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), _NO_QUEUE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    partition = queue_arn.split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-ws2w-role-")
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
        Name=ctx.unique_name("sim2real-xsvc-ws2w-api-"), ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action", Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), _NOT_FOUND_API))

    # $connect is answered by the check's own function; the frames go straight to SQS.
    fn_role = ctx.unique_name("sim2real-xsvc-ws2w-fn-")
    fn_role_arn = iam.create_role(
        RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, fn_role), _NO_ENTITY))
    fn = ctx.unique_name("sim2real-xsvc-ws2w-fn-")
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

    to_sqs = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS", IntegrationMethod="POST",
        IntegrationUri=f"arn:{partition}:apigateway:{ctx.region}:sqs:path/{ctx.account}/{queue}",
        CredentialsArn=role_arn, PassthroughBehavior="NEVER",
        TemplateSelectionExpression="\\$default", RequestTemplates={"$default": _FORM},
        RequestParameters={
            "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"
        },
    )["IntegrationId"]
    agw.create_integration_response(ApiId=api_id, IntegrationId=to_sqs,
                                    IntegrationResponseKey="$default")
    route = agw.create_route(ApiId=api_id, RouteKey=_ROUTE_KEY, Target=f"integrations/{to_sqs}",
                             RouteResponseSelectionExpression="$default")["RouteId"]
    agw.create_route_response(ApiId=api_id, RouteId=route, RouteResponseKey="$default")
    agw.create_stage(ApiId=api_id, StageName=_STAGE, Tags={"sim2real": CHECK})
    agw.create_deployment(ApiId=api_id, StageName=_STAGE)

    ws = _open(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    try:
        # The role's grant becomes usable some time after PutRolePolicy; the control frame is
        # resent (bounded) until SQS accepts one.
        for attempt in range(8):
            before = f"control {attempt} {ctx.unique_name('n')}"
            ws.send(json.dumps({"action": _ROUTE_KEY, "note": before}))
            control = json.loads(ws.recv())
            if "SendMessageResponse" in control:
                break
            time.sleep(min(2 ** attempt, 8))
        assert "SendMessageResponse" in control, f"the control frame was refused: {control!r}"

        # The one break: no note, so the template renders an empty MessageBody.
        ws.send(json.dumps({"action": _ROUTE_KEY}))
        refused = json.loads(ws.recv())
        after = f"neighbour {ctx.unique_name('n')}"
        ws.send(json.dumps({"action": _ROUTE_KEY, "note": after}))
        neighbour = json.loads(ws.recv())
    finally:
        ws.close()

    assert refused.get("Error") == _REFUSAL, (
        f"the frame without a note relayed {refused!r}, expected Error {_REFUSAL!r}"
    )
    assert "SendMessageResponse" in neighbour, f"the frame after the refusal relayed {neighbour!r}"
    held: set[str] = set()
    deadline = time.monotonic() + 60.0
    while {before, after} - held and time.monotonic() < deadline:
        held |= {m["Body"] for m in _messages(sqs, queue_url, 10.0)}
    held |= {m["Body"] for m in _messages(sqs, queue_url, 10.0)}
    assert held == {before, after}, (
        f"the queue holds {sorted(held)!r}; only the two accepted frames {[before, after]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
