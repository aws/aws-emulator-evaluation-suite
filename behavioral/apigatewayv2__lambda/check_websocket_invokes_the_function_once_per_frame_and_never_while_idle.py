"""websocket-invokes-the-function-once-per-frame-and-never-while-idle."""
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

CHECK = "websocket-invokes-the-function-once-per-frame-and-never-while-idle"
GROUP = "websocket-invocation"
SERVICES = ["apigatewayv2", "lambda"]

_STAGE = "live"
_TAGS = {"sim2real": "websocket-per-frame"}

_HANDLER = """
import json
import os
import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    rc = event.get("requestContext") or {}
    _sqs.send_message(QueueUrl=os.environ["TALLY_URL"], MessageBody=json.dumps({
        "invocation": context.aws_request_id,
        "eventType": rc.get("eventType"),
        "routeKey": rc.get("routeKey"),
        "connectionId": rc.get("connectionId"),
        "body": event.get("body"),
    }))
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


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _drop_function(lam, name: str) -> None:
    """Delete the function and wait until it no longer resolves, so its role outlives it."""
    lam.delete_function(FunctionName=name)
    for _ in range(30):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name!r} still resolves after its delete")


def _role(ctx, iam, queue_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-wsfn-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]

    def _drop() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="tally", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                                                "Resource": queue_arn}]}))
    return arn


def _create_function(lam, args: dict) -> str:
    """CreateFunction, retried only while the new execution role is still propagating."""
    for attempt in range(10):
        try:
            return lam.create_function(**args)["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed by Lambda" not in err.get("Message", "") or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _drain(sqs, url: str) -> list[dict]:
    """Every tally record currently visible, deleted as read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for msg in got.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _collect_until(sqs, url: str, seen: dict, done, what: str, budget_s: float = 90.0) -> float:
    """Gather records into ``seen`` (keyed by invocation) until ``done(seen)``; returns seconds."""
    start = time.monotonic()
    while not done(seen):
        for rec in _drain(sqs, url):
            seen[rec["invocation"]] = rec
        if done(seen):
            break
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{what} never arrived in {budget_s}s; tally {list(seen.values())!r}")
    return time.monotonic() - start


def _sslopt(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _upgrade_headers(ctx, url: str) -> list[str]:
    """SigV4 headers for the upgrade GET, signed for execute-api with the run's credentials."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    parts = urlsplit(url)
    scheme = "https" if parts.scheme == "wss" else "http"
    req = AWSRequest(method="GET", url=f"{scheme}://{parts.netloc}{parts.path}",
                     headers={"Host": parts.netloc})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return [f"{k}: {v}" for k, v in req.headers.items() if k != "Host"]


def _connect(ctx, url: str):
    """The signed upgrade, retried while the stage and the function grant settle."""
    import websocket

    for attempt in range(10):
        try:
            return websocket.create_connection(url, timeout=20, sslopt=_sslopt(ctx),
                                               header=_upgrade_headers(ctx, url))
        except (websocket.WebSocketException, OSError) as exc:
            if attempt == 9:
                raise AssertionError(f"the signed upgrade was never accepted: {exc!r}") from exc
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "concern:eventing", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A WebSocket API invokes its Lambda integration once at $connect and once per frame the client
    sends, each a separate invocation on the same connectionId, and none while the open connection
    is idle: the backend is called per message, not kept attached to the connection.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-overview.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    gw = ctx.client("apigatewayv2")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    base = ctx.unique_name("sim2real-xsvc-ws-")

    queue_url = sqs.create_queue(QueueName=f"{base}-tally", tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _role(ctx, iam, queue_arn)

    fn = f"{base}-fn"
    ctx.on_cleanup(_teardown(lambda: _drop_function(lam, fn), "ResourceNotFoundException"))
    fn_arn = _create_function(lam, {
        "FunctionName": fn, "Runtime": "python3.13", "Handler": "index.handler", "Role": role_arn,
        "Code": {"ZipFile": _zip()}, "Timeout": 15, "Tags": _TAGS,
        "Environment": {"Variables": {"TALLY_URL": queue_url}}})
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = gw.create_api(Name=base, ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="ws-invoke", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    integration = gw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY",
        IntegrationUri=(f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/"
                        f"functions/{fn_arn}/invocations"))["IntegrationId"]
    gw.create_route(ApiId=api_id, RouteKey="$connect", AuthorizationType="AWS_IAM",
                    Target=f"integrations/{integration}")
    gw.create_route(ApiId=api_id, RouteKey="$default", Target=f"integrations/{integration}")
    gw.create_stage(ApiId=api_id, StageName=_STAGE, Tags=_TAGS)
    dep = gw.create_deployment(ApiId=api_id, StageName=_STAGE)["DeploymentId"]
    for _ in range(20):
        status = gw.get_deployment(ApiId=api_id, DeploymentId=dep)["DeploymentStatus"]
        if status != "PENDING":
            break
        time.sleep(2)
    assert status == "DEPLOYED", f"the deployment ended {status!r}, expected DEPLOYED"

    seen: dict[str, dict] = {}
    conn = _connect(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    ctx.on_cleanup(conn.close)
    _collect_until(sqs, queue_url, seen,
                   lambda s: any(r["eventType"] == "CONNECT" for r in s.values()), "the $connect call")

    def frames(s):
        return sorted(r["body"] for r in s.values() if r["eventType"] == "MESSAGE")

    conn.send("frame-one")
    latency = _collect_until(sqs, queue_url, seen, lambda s: frames(s) == ["frame-one"],
                             "the first frame's invocation")
    # The connection stays open and silent: any record arriving now is an invocation no frame caused.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    idle: list[dict] = []
    while time.monotonic() < deadline:
        idle.extend(r for r in _drain(sqs, queue_url) if r["invocation"] not in seen)
    assert idle == [], f"{len(idle)} invocation(s) ran while the connection sent nothing: {idle!r}"

    conn.send("frame-two")
    conn.send("frame-three")
    _collect_until(sqs, queue_url, seen, lambda s: len(frames(s)) >= 3, "the later frames' invocations")
    # Silent again: a second invocation for frame two or three lands here and fails the count below.
    settle_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < settle_until:
        for rec in _drain(sqs, queue_url):
            seen[rec["invocation"]] = rec
    conn.close()

    records = list(seen.values())
    kinds = sorted((r["eventType"], r["routeKey"]) for r in records)
    assert kinds == [("CONNECT", "$connect")] + [("MESSAGE", "$default")] * 3, (
        f"invocations by event type and route were {kinds!r}, expected one $connect and three frames")
    assert frames(seen) == ["frame-one", "frame-three", "frame-two"], (
        f"the frame invocations carried bodies {frames(seen)!r}")
    connections = {r["connectionId"] for r in records}
    assert len(connections) == 1 and None not in connections, (
        f"the invocations named {len(connections)} connection id(s), expected the one connection")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
