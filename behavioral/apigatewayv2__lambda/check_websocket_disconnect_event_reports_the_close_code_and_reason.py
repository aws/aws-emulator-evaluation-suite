"""websocket-disconnect-event-reports-the-close-code-and-reason."""
from __future__ import annotations

import io
import json
import ssl
import time
import zipfile

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-disconnect-event-reports-the-close-code-and-reason"
GROUP = "websocket"
SERVICES = ["apigatewayv2", "lambda"]

_STAGE = "live"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}

# The $disconnect handler reports what it saw to the watcher socket named in its environment.
_HANDLER = '''
import json
import os

import boto3


def handler(event, context):
    rc = event.get("requestContext") or {}
    kind = rc.get("eventType")
    if kind == "MESSAGE":
        return {"statusCode": 200, "body": json.dumps({"me": rc.get("connectionId")})}
    if kind == "DISCONNECT" and os.environ.get("WATCHER"):
        mgmt = boto3.client("apigatewaymanagementapi",
                            endpoint_url="https://" + rc["domainName"] + "/" + rc["stage"])
        report = {"gone": rc.get("connectionId"),
                  "code": rc.get("disconnectStatusCode"),
                  "reason": rc.get("disconnectReason")}
        mgmt.post_to_connection(ConnectionId=os.environ["WATCHER"],
                                Data=json.dumps(report).encode())
    return {"statusCode": 200}
'''


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait(probe, done, *, timeout_s: float, what: str, interval_s: float = 2.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {timeout_s}s, last {last!r}")
        time.sleep(interval_s)


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"cert_reqs": ssl.CERT_REQUIRED, "ca_certs": verify}
    return {"cert_reqs": ssl.CERT_REQUIRED}


def _open(ctx, url: str):
    """A socket on ``url``; a refused handshake is retried while the new stage settles."""
    last = None
    for attempt in range(12):
        try:
            return websocket.create_connection(url, timeout=30, sslopt=_sslopt(ctx.http_verify))
        except (websocket.WebSocketBadStatusException, OSError) as exc:
            last = exc
            time.sleep(min(2 + attempt, 8))
    raise AssertionError(f"the WebSocket handshake at the stage never succeeded: {last!r}")


def _me(ws) -> str:
    ws.send(json.dumps({"action": "me"}))
    return json.loads(ws.recv())["me"]


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-wsdisc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"},
        {"Effect": "Allow", "Action": "execute-api:ManageConnections", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _function(ctx, role_arn: str) -> dict:
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-wsdisc-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)

    def create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=15, Tags=_TAGS)
        except ClientError as exc:
            # A new execution role is not assumable at once (IAM propagation).
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    created = _wait(create, lambda r: r is not None, timeout_s=120, interval_s=5,
                    what="create_function once the role is assumable")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait(lambda: lam.get_function_configuration(FunctionName=name)["State"],
          lambda s: s == "Active", timeout_s=120, what="function Active")
    return {"name": name, "arn": created["FunctionArn"]}


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "concern:eventing", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """The $disconnect event carries the client's close code and reason, for a normal 1000 and an
    application 4000 close, and its own code and reason when DeleteConnection ends the socket.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-route-keys-connect-disconnect.html
    """
    v2 = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    fn = _function(ctx, _role(ctx))
    api = v2.create_api(Name=ctx.unique_name("sim2real-behav-wsdisc-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn["name"], StatementId="ws-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    integ = v2.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                  IntegrationUri=fn["arn"])["IntegrationId"]
    for key in ("$connect", "$disconnect", "me"):
        route = v2.create_route(ApiId=api_id, RouteKey=key, Target=f"integrations/{integ}")
        if key == "me":
            v2.create_route_response(ApiId=api_id, RouteId=route["RouteId"],
                                     RouteResponseKey="$default")
    deployment = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    v2.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=deployment, Tags=_TAGS)
    _wait(lambda: v2.get_deployment(ApiId=api_id, DeploymentId=deployment)["DeploymentStatus"],
          lambda s: s != "PENDING", timeout_s=60, what="deployment leaves PENDING")
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    watcher = _open(ctx, url)
    ctx.on_cleanup(watcher.close)
    watcher_id = _me(watcher)
    lam.update_function_configuration(FunctionName=fn["name"],
                                      Environment={"Variables": {"WATCHER": watcher_id}})
    _wait(lambda: lam.get_function_configuration(FunctionName=fn["name"]).get("LastUpdateStatus"),
          lambda s: s == "Successful", timeout_s=120, what="function update applied")

    def report_for(gone_id: str, step: str) -> dict:
        watcher.settimeout(60)
        others = []
        while True:
            try:
                got = json.loads(watcher.recv())
            except websocket.WebSocketTimeoutException:
                raise AssertionError(
                    f"no $disconnect report reached the watcher within 60 s after {step}; "
                    f"other reports {others!r}") from None
            if got.get("gone") == gone_id:
                return got
            others.append(got)

    seen = {}
    for code, reason in ((1000, "done for today"), (4000, "client shutting down")):
        ws = _open(ctx, url)
        cid = _me(ws)
        ws.close(status=code, reason=reason.encode())
        seen[code] = report_for(cid, f"a client close {code}")
        assert seen[code] == {"gone": cid, "code": code, "reason": reason}, (
            f"$disconnect after a client close {code} {reason!r} reported {seen[code]!r}"
        )

    ws = _open(ctx, url)
    ctx.on_cleanup(ws.close)
    cid = _me(ws)
    mgmt = ctx.client("apigatewaymanagementapi",
                      endpoint_url=ctx.stage_url(api["ApiEndpoint"], _STAGE, management=True))
    mgmt.delete_connection(ConnectionId=cid)
    deleted = report_for(cid, "DeleteConnection")
    want = {"gone": cid, "code": 1000, "reason": "Connection Closed Normally"}
    assert deleted == want, f"$disconnect after DeleteConnection reported {deleted!r}, expected {want!r}"

    # The watcher itself was never closed: it still answers on the same connection.
    assert _me(watcher) == watcher_id, "the watcher connection changed identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
