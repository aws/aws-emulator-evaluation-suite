"""websocket-connect-api-key-required-handshake-without-key-rejected."""
from __future__ import annotations

import base64
import http.client
import io
import json
import os
import ssl
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-connect-api-key-required-handshake-without-key-rejected"
GROUP = "websocket-dataplane"
SERVICES = ["apigatewayv2"]

_STAGE = "edge"
_HANDLER = (
    "import json\n"
    "def handler(event, context):\n"
    "    q = event.get('queryStringParameters') or {}\n"
    "    print('OPENED ' + q.get('probe', '-'))\n"
    "    return {'statusCode': 200}\n"
)
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, or 300 s outside a runner's budget."""
    left = ctx.time_left()
    return 300.0 if left is None else left


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until several consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name!r} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", source)
    return buf.getvalue()


def _upgrade(ctx, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
    """One WebSocket opening handshake to ``url``: the status code and, unless 101, the body."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    if parts.scheme == "wss":
        verify = ctx.http_verify
        tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=20, context=tls)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=20)
    try:
        conn.request("GET", path, headers={
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
            "Sec-WebSocket-Version": "13",
            **headers,
        })
        resp = conn.getresponse()
        return resp.status, b"" if resp.status == 101 else resp.read()
    finally:
        conn.close()


def _opened(logs, group: str, probe: str) -> list[str]:
    """The handler's log lines recording a connection opened with ``probe``."""
    found = []
    kwargs = {"logGroupName": group, "filterPattern": f'"OPENED {probe}"'}
    while True:
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return found
            raise
        found += [e["message"].strip() for e in page.get("events", [])]
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


def _poll_opened(logs, group: str, probe: str, window_s: float) -> list[str]:
    """Read the handler's lines for ``probe`` until one arrives or ``window_s`` has passed."""
    deadline = time.monotonic() + window_s
    found = _opened(logs, group, probe)
    while not found and time.monotonic() < deadline:
        time.sleep(2)
        found = _opened(logs, group, probe)
    return found


def _remove_stage_then_delete(apigw, plan_id: str, api_id: str) -> None:
    apigw.update_usage_plan(
        usagePlanId=plan_id,
        patchOperations=[{"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}],
    )
    apigw.delete_usage_plan(usagePlanId=plan_id)


@tags(
    "axis:rejection",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A WebSocket $connect route that requires an API key refuses a handshake with no key or an
    unknown key with 403 before its integration runs, and upgrades one carrying a key in the
    stage's usage plan.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    agw = ctx.client("apigatewayv2")
    apigw = ctx.client("apigateway")

    fn_name = ctx.unique_name("sim2real-behav-wskey-fn-")
    group = f"/aws/lambda/{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    role_name = ctx.unique_name("sim2real-behav-wskey-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="own-log-group",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*",
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="own-log-group"), "NoSuchEntity"
    ))

    # Lambda refuses a role IAM has not yet propagated; no API reports when it has.
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="main.handler",
                Code={"ZipFile": _package(_HANDLER)},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or _time_left(ctx) < 90:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert fn_arn, "the function was never created: Lambda kept refusing its new role"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-behav-wskey-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        ApiKeySelectionExpression="$request.header.x-api-key",
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="websocket-connect",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/$connect",
    )
    integ_id = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn
    )["IntegrationId"]
    route = agw.create_route(
        ApiId=api_id, RouteKey="$connect", Target=f"integrations/{integ_id}", ApiKeyRequired=True
    )
    assert route.get("ApiKeyRequired") is True, f"route stored ApiKeyRequired={route.get('ApiKeyRequired')!r}"
    agw.create_stage(ApiId=api_id, StageName=_STAGE, AutoDeploy=True, Tags={"sim2real": CHECK})

    plan_id = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-behav-wskey-plan-"),
        apiStages=[{"apiId": api_id, "stage": _STAGE}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: _remove_stage_then_delete(apigw, plan_id, api_id), "NotFoundException"))
    key = apigw.create_api_key(
        name=ctx.unique_name("sim2real-behav-wskey-key-"), enabled=True, tags={"sim2real": CHECK}
    )
    key_id = key["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key_id), "NotFoundException"))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_usage_plan_key(usagePlanId=plan_id, keyId=key_id), "NotFoundException"
    ))

    base = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    # Positive control: the planned key upgrades once the stage and the plan's key are served.
    granted = f"k{os.urandom(6).hex()}"
    deadline = time.monotonic() + max(30.0, min(180.0, _time_left(ctx) - 120))
    status, body = _upgrade(ctx, f"{base}?probe={granted}", {"x-api-key": key["value"]})
    while status != 101 and time.monotonic() < deadline:
        time.sleep(2)
        status, body = _upgrade(ctx, f"{base}?probe={granted}", {"x-api-key": key["value"]})
    assert status == 101, f"a handshake with the planned key answered {status} {body!r}, not 101"
    sent = time.monotonic()
    lines = _poll_opened(logs, group, granted, max(20.0, min(90.0, _time_left(ctx) - 90)))
    latency = time.monotonic() - sent
    assert lines == [f"OPENED {granted}"], f"the $connect handler logged {lines!r} for the keyed handshake"

    bare = f"n{os.urandom(6).hex()}"
    b_status, b_body = _upgrade(ctx, f"{base}?probe={bare}", {})
    assert b_status == 403, f"a handshake without a key answered {b_status} {b_body!r}, not 403"
    b_doc = json.loads(b_body)
    assert b_doc.get("message") == "Forbidden", f"keyless refusal body was {b_body!r}"
    assert sorted(b_doc) == ["connectionId", "message", "requestId"], f"keyless refusal body was {b_body!r}"

    stranger = f"u{os.urandom(6).hex()}"
    u_status, u_body = _upgrade(ctx, f"{base}?probe={stranger}", {"x-api-key": "a" * 40})
    assert u_status == 403, f"a handshake with an unknown key answered {u_status} {u_body!r}, not 403"
    u_doc = json.loads(u_body)
    assert u_doc.get("message") == "Forbidden", f"unknown-key refusal body was {u_body!r}"
    # Some accounts add connectionId and requestId to the unknown-key refusal, others send only message.
    assert set(u_doc) <= {"connectionId", "message", "requestId"}, f"unknown-key refusal body was {u_body!r}"

    window = max(10.0, 3 * latency)
    for probe in (bare, stranger):
        late = _poll_opened(logs, group, probe, window)
        assert late == [], f"a refused handshake still reached the $connect handler: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
