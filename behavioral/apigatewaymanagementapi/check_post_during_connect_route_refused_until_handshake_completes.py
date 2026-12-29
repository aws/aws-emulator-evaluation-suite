"""post-during-connect-route-refused-until-handshake-completes."""
from __future__ import annotations

import io
import json
import re
import ssl
import time
import zipfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-during-connect-route-refused-until-handshake-completes"
GROUP = "state"
SERVICES = ["apigatewaymanagementapi"]

_STAGE = "probe"
_EARLY_BODY = b"sent-while-connect-route-runs"
# A WebSocket connection id is an opaque base64-style token with "=" padding.
_CONNECTION_ID = re.compile(r"[A-Za-z0-9+/_-]{8,}={1,2}")

# One function serves both routes. On $connect it posts to the connecting id and logs what the
# management API answered; on $default it posts the caller's own id back so the client learns it.
_HANDLER = r'''
import json
import boto3
from botocore.exceptions import ClientError


def _mgmt(rc):
    return boto3.client(
        "apigatewaymanagementapi",
        endpoint_url="https://" + rc["domainName"] + "/" + rc["stage"],
    )


def handler(event, context):
    rc = event["requestContext"]
    cid = rc["connectionId"]
    if rc["routeKey"] == "$connect":
        token = (event.get("queryStringParameters") or {}).get("token", "")
        outcome = {"token": token, "connectionId": cid, "accepted": True}
        try:
            _mgmt(rc).post_to_connection(ConnectionId=cid, Data=EARLY)
        except ClientError as exc:
            outcome = {
                "token": token,
                "connectionId": cid,
                "accepted": False,
                "code": exc.response.get("Error", {}).get("Code"),
                "message": exc.response.get("Error", {}).get("Message", ""),
                "status": exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode"),
            }
        print("CONNECT-OUTCOME " + json.dumps(outcome, sort_keys=True))
        return {"statusCode": 200}
    if rc["routeKey"] == "$default":
        _mgmt(rc).post_to_connection(
            ConnectionId=cid, Data=json.dumps({"self": cid}).encode()
        )
    return {"statusCode": 200}
'''.replace("EARLY", repr(_EARLY_BODY))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 90.0) -> None:
    """Delete ``name`` until several reads in a row find it absent; a late flush recreates it."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _sslopt(ctx) -> dict:
    return {"context": _ssl_context(ctx.http_verify)}


def _cap(ctx, wanted: float, margin: float = 30.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _make_role(ctx, iam, api_arn_prefix: str) -> str:
    name = ctx.unique_name("sim2real-agwm-connect-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole answered a role ARN of an unexpected form ({len(arn)} chars)"
    )
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=basic)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=basic), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "execute-api:ManageConnections",
                       "Resource": f"{api_arn_prefix}/*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="manage-own-connections",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="manage-own-connections"),
        "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, logs, role_arn: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-agwm-connect-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip_handler()
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": code}, Timeout=20, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}",
        arn,
    ), f"CreateFunction answered a function ARN of an unexpected form ({len(arn)} chars)"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _open(ctx, url: str):
    """A client socket on the stage, retried while a new stage answers the upgrade with an error."""
    import websocket

    last = None
    for attempt in range(8):
        try:
            return websocket.create_connection(url, sslopt=_sslopt(ctx), timeout=30)
        except (websocket.WebSocketBadStatusException, OSError) as exc:
            last = exc
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the WebSocket handshake to the stage never succeeded: {last!r}")


def _next_text(ws) -> bytes:
    """The next data frame's bytes; a close or a quiet socket fails with what was seen."""
    import websocket

    opcode, data = ws.recv_data(control_frame=False)
    if opcode == websocket.ABNF.OPCODE_CLOSE:
        raise AssertionError(f"the socket closed instead of delivering a message: {data!r}")
    return data


def _connect_outcome(ctx, logs, group: str, token: str) -> dict:
    """The record the $connect handler logged for ``token``, polled until it is readable."""
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        events = []
        try:
            # A filtered read may answer a partial page with a token: follow every page.
            pages = logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern=f'"CONNECT-OUTCOME" "{token}"'
            )
            for page in pages:
                events.extend(page["events"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        for ev in events:
            line = ev["message"].split("CONNECT-OUTCOME ", 1)[-1].strip()
            record = json.loads(line)
            if record.get("token") == token:
                return record
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the $connect handler's outcome for this connection never reached {group}")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """PostToConnection from the $connect route to the connecting id is refused with GoneException
    (410), since the connection exists only once $connect completes; afterwards the same post is
    delivered, and the refused payload never reaches the client.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-route-keys-connect-disconnect.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-how-to-call-websocket-api-connections.html
    """
    apigw = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    api = apigw.create_api(
        Name=ctx.unique_name("sim2real-agwm-connect-"), ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action", Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateApi answered an ApiId that is not 10 lowercase alphanumerics: {api_id!r}"
    )
    endpoint = urlsplit(api["ApiEndpoint"])
    assert endpoint.scheme == "wss" and (endpoint.hostname or "").startswith(
        f"{api_id}.execute-api."), (
        f"a WebSocket API's ApiEndpoint must be wss:// on the {api_id}.execute-api host; "
        f"got scheme {endpoint.scheme!r}, host starting {(endpoint.hostname or '')[:24]!r}"
    )
    api_arn_prefix = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"

    role_arn = _make_role(ctx, iam, api_arn_prefix)
    fn_name, fn_arn = _create_function(ctx, lam, logs, role_arn)
    lam.add_permission(
        FunctionName=fn_name, StatementId="websocket-routes", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com", SourceArn=f"{api_arn_prefix}/*",
    )

    integration = apigw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY",
        IntegrationUri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{fn_arn}/invocations",
    )["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", integration), (
        f"CreateIntegration answered an IntegrationId that is not 7 lowercase alphanumerics: "
        f"{integration!r}"
    )
    for route_key in ("$connect", "$default"):
        apigw.create_route(ApiId=api_id, RouteKey=route_key,
                           Target=f"integrations/{integration}")
    apigw.create_stage(ApiId=api_id, StageName=_STAGE, Tags={"sim2real": CHECK})
    apigw.create_deployment(ApiId=api_id, StageName=_STAGE)

    stage_url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    mgmt = ctx.client("apigatewaymanagementapi",
                      endpoint_url=ctx.stage_url(api["ApiEndpoint"], _STAGE, management=True))
    group = f"/aws/lambda/{fn_name}"

    # The handler's ManageConnections grant may not be in force on the first connections: an
    # AccessDeniedException then is the role propagating, so connect again with a fresh token.
    record, ws, own_id = None, None, None
    for attempt in range(6):
        token = ctx.unique_name("t")
        opened_at = datetime.now(timezone.utc)
        sock = _open(ctx, f"{stage_url}?token={token}")
        ctx.on_cleanup(sock.close)
        sock.send(json.dumps({"action": "whoami"}))
        first = _next_text(sock)
        assert first != _EARLY_BODY, (
            "the payload posted while $connect ran reached the client as its first message"
        )
        reply = json.loads(first)
        record = _connect_outcome(ctx, logs, group, token)
        if record.get("code") != "AccessDeniedException":
            ws, own_id = sock, reply["self"]
            assert isinstance(own_id, str) and _CONNECTION_ID.fullmatch(own_id), (
                f"the $default route saw a connection id that is not a non-empty token ending "
                f"in '=' padding: {own_id!r}"
            )
            break
        sock.close()
        time.sleep(min(2 ** attempt, 10))
    assert ws is not None, f"the $connect handler stayed unauthorised for ManageConnections: {record!r}"

    assert record["connectionId"] == own_id, (
        f"the $connect handler saw connection {len(record['connectionId'])} chars long, the "
        f"$default route another; the two must be the same connection"
    )
    got = (record["accepted"], record.get("code"), record.get("message"), record.get("status"))
    assert got == (False, "GoneException", "", 410), (
        f"PostToConnection during $connect answered (accepted, code, message, status) {got!r}; "
        f"expected (False, 'GoneException', '', 410) because the connection is not yet established"
    )

    # Positive control on the same id, once the handshake has completed.
    later = json.dumps({"after-connect": ctx.unique_name("m")}).encode()
    mgmt.post_to_connection(ConnectionId=own_id, Data=later)
    delivered = _next_text(ws)
    assert delivered == later, (
        f"after the handshake the post was accepted but the client read {delivered[:120]!r} next, "
        f"not the {len(later)}-byte payload; the refused $connect payload must never be delivered"
    )
    info = mgmt.get_connection(ConnectionId=own_id)
    connected_at = info.get("ConnectedAt")
    assert isinstance(connected_at, datetime), (
        f"GetConnection on the live id answered ConnectedAt {connected_at!r}, not a timestamp"
    )
    # Clocks differ between this host and AWS; allow a few seconds either side.
    slack = timedelta(seconds=5)
    read_at = datetime.now(timezone.utc)
    assert opened_at - slack <= connected_at <= read_at + slack, (
        f"GetConnection's ConnectedAt {connected_at.isoformat()} is outside the span from "
        f"opening the socket ({opened_at.isoformat()}) to reading it ({read_at.isoformat()})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
