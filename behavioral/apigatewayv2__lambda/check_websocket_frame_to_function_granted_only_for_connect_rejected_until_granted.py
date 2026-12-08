"""websocket-frame-to-function-granted-only-for-connect-rejected-until-granted."""
from __future__ import annotations

import io
import json
import ssl
import time
import zipfile
from urllib.parse import urlsplit

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-frame-to-function-granted-only-for-connect-rejected-until-granted"
GROUP = "websocket-invoke-permission"
SERVICES = ["apigatewayv2", "lambda"]

_STAGE = "live"
_TAGS = {"sim2real": "websocket-grant-scope"}

_HANDLER = """
import json
import os
import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    rc = event.get("requestContext") or {}
    _sqs.send_message(QueueUrl=os.environ["SEEN_URL"], MessageBody=json.dumps({
        "id": context.aws_request_id, "route": rc.get("routeKey"),
        "conn": rc.get("connectionId"), "body": event.get("body")}))
    return {"statusCode": 200}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _remove_function(lam, name: str) -> None:
    """Delete the function, then poll until it is gone so the role is removed after it."""
    lam.delete_function(FunctionName=name)
    for _ in range(30):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name!r} is still readable after DeleteFunction")


def _exec_role(ctx, iam, queue_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-wsgrant-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]

    def _remove() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_remove, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="send-seen", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))
    return arn


def _new_function(lam, spec: dict) -> str:
    """CreateFunction, repeated only while the fresh role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**spec)["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidParameterValueException"
                           and "cannot be assumed by Lambda" in err.get("Message", ""))
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _read_seen(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    rows = []
    for msg in got.get("Messages", []):
        rows.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return rows


def _sslopt(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _sigv4_headers(ctx, url: str) -> list[str]:
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    parts = urlsplit(url)
    req = AWSRequest(method="GET",
                     url=f"{'https' if parts.scheme == 'wss' else 'http'}://{parts.netloc}{parts.path}",
                     headers={"Host": parts.netloc})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return [f"{k}: {v}" for k, v in req.headers.items() if k != "Host"]


def _open(ctx, url: str):
    """The IAM-signed upgrade, repeated while the stage and the $connect grant settle."""
    import websocket

    for attempt in range(10):
        try:
            return websocket.create_connection(url, timeout=20, sslopt=_sslopt(ctx),
                                               header=_sigv4_headers(ctx, url))
        except (websocket.WebSocketException, OSError) as exc:
            if attempt == 9:
                raise AssertionError(f"the signed upgrade was never accepted: {exc!r}") from exc
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A function grant scoped to a WebSocket API's $connect route admits the connection but not a
    $default frame: the frame gets an Internal server error frame and the function never runs on it,
    until a grant for $default lets the next frame through to the same function.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    gw = ctx.client("apigatewayv2")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    stem = ctx.unique_name("sim2real-xsvc-wsg-")

    seen_url = sqs.create_queue(QueueName=f"{stem}-seen", tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=seen_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    seen_arn = sqs.get_queue_attributes(QueueUrl=seen_url,
                                        AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _exec_role(ctx, iam, seen_arn)

    fn = f"{stem}-fn"
    ctx.on_cleanup(_teardown(lambda: _remove_function(lam, fn), "ResourceNotFoundException"))
    fn_arn = _new_function(lam, {
        "FunctionName": fn, "Runtime": "python3.13", "Handler": "index.handler", "Role": role_arn,
        "Code": {"ZipFile": _package()}, "Timeout": 15, "Tags": _TAGS,
        "Environment": {"Variables": {"SEEN_URL": seen_url}}})
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = gw.create_api(Name=stem, ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))
    source = f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*"
    lam.add_permission(FunctionName=fn, StatementId="connect-only", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com", SourceArn=f"{source}/$connect")
    target = "integrations/" + gw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY",
        IntegrationUri=(f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/"
                        f"functions/{fn_arn}/invocations"))["IntegrationId"]
    gw.create_route(ApiId=api_id, RouteKey="$connect", AuthorizationType="AWS_IAM", Target=target)
    gw.create_route(ApiId=api_id, RouteKey="$default", Target=target)
    gw.create_stage(ApiId=api_id, StageName=_STAGE, Tags=_TAGS)
    dep = gw.create_deployment(ApiId=api_id, StageName=_STAGE)["DeploymentId"]
    for _ in range(20):
        state = gw.get_deployment(ApiId=api_id, DeploymentId=dep)["DeploymentStatus"]
        if state != "PENDING":
            break
        time.sleep(2)
    assert state == "DEPLOYED", f"the deployment ended {state!r}, expected DEPLOYED"

    start = time.monotonic()
    conn = _open(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    ctx.on_cleanup(conn.close)
    rows: list[dict] = []
    while not any(r["route"] == "$connect" for r in rows):
        rows.extend(_read_seen(sqs, seen_url))
        assert time.monotonic() - start < 90, f"the granted $connect never ran the function: {rows!r}"
    latency = time.monotonic() - start
    conn_id = next(r["conn"] for r in rows if r["route"] == "$connect")

    conn.send("held-back")
    frame = json.loads(conn.recv())
    assert (frame.get("message"), frame.get("connectionId")) == ("Internal server error", conn_id), (
        f"the ungranted frame was answered {frame!r}, expected Internal server error on this connection")
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    leaked: list[dict] = []
    while time.monotonic() < deadline:
        leaked.extend(r for r in _read_seen(sqs, seen_url) if r["route"] != "$connect")
    assert leaked == [], f"the function ran on {len(leaked)} ungranted frame(s): {leaked!r}"

    lam.add_permission(FunctionName=fn, StatementId="default-too", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com", SourceArn=f"{source}/$default")
    delivered: list[dict] = []
    for attempt in range(10):
        body = f"granted-{attempt}"
        conn.send(body)
        until = time.monotonic() + 15
        while not delivered and time.monotonic() < until:
            delivered.extend(r for r in _read_seen(sqs, seen_url) if r["route"] == "$default")
        if delivered:
            break
    conn.close()
    assert delivered, "no frame reached the function after the $default grant was added"
    bodies = {r["body"] for r in delivered}
    assert "held-back" not in bodies and all(b.startswith("granted-") for b in bodies), (
        f"after the grant the function saw bodies {sorted(bodies)!r}")
    assert {r["conn"] for r in delivered} == {conn_id}, (
        "a granted frame reached the function under a different connection id")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
