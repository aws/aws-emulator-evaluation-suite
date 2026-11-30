"""gateway-http-target-request-interceptor-input-is-http-version-1-0."""
from __future__ import annotations

import base64
import io
import json
import time
import uuid
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-http-target-request-interceptor-input-is-http-version-1-0"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

# The interceptor describes the payload it was handed and sends that description on as the body.
_INTERCEPTOR_SOURCE = """
import base64
import json


def handle(event, context):
    section = event.get("http") or {}
    request = section.get("gatewayRequest") or {}
    raw = request.get("body")
    summary = {
        "version": event.get("interceptorInputVersion"),
        "sections": sorted(k for k in event if k != "interceptorInputVersion"),
        "path": request.get("path"),
        "method": request.get("httpMethod"),
        "headerNames": sorted(request["headers"]) if request.get("headers") is not None else None,
        "bodyText": base64.b64decode(raw).decode("utf-8") if isinstance(raw, str) else None,
    }
    encoded = base64.b64encode(json.dumps(summary).encode("utf-8")).decode("ascii")
    return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayRequest": {"body": encoded}}}
"""

# The target answers with exactly the body that reached it.
_TARGET_SOURCE = """
import base64


def handle(event, context):
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode("utf-8")
    return {"statusCode": 200, "headers": {"content-type": "application/json"}, "body": body}
"""

_SETTLED = {"READY", "FAILED", "UPDATE_UNSUCCESSFUL", "SYNCHRONIZE_UNSUCCESSFUL"}
_BUSY = {"CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"}


def _trust(principal: str, account: str | None = None) -> str:
    statement = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if account:
        statement["Condition"] = {"StringEquals": {"aws:SourceAccount": account}}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _undo(fn, *gone: str):
    """A cleanup that treats only the named not-found codes as already deleted."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _left(ctx, cap: float, floor: float = 20.0) -> float:
    remaining = ctx.time_left()
    return cap if remaining is None else max(floor, min(cap, remaining - 30.0))


def _drain_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete the group until three reads in a row miss it."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _undo(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name!r} kept returning for {budget_s}s")
            time.sleep(2)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, logs, name: str, role_arn: str, source: str) -> str:
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{name}"))
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="fn.handle",
                Code={"ZipFile": _zip(source)},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert arn, f"CreateFunction never accepted the new execution role for {name!r}"
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _settle(read, what: str, budget_s: float) -> dict:
    stop = time.monotonic() + budget_s
    while True:
        item = read()
        if item["status"] in _SETTLED:
            return item
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {item['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove(read, delete, what: str, budget_s: float = 240.0) -> None:
    """Delete once the resource leaves a busy status, then wait for its not-found."""
    stop = time.monotonic() + budget_s
    asked = False
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in _BUSY:
            _undo(delete, "ResourceNotFoundException")()
            asked = True
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {status!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _signed_post(ctx, url: str, payload: bytes, extra: dict | None = None) -> tuple[int, str]:
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(
        method="POST", url=url, data=payload,
        headers={"content-type": "application/json", **(extra or {})},
    )
    SigV4Auth(frozen, "bedrock-agentcore", ctx.region).add_auth(request)
    verify = ctx.http_verify
    pool = urllib3.PoolManager(
        cert_reqs="CERT_REQUIRED" if verify else "CERT_NONE",
        ca_certs=verify if isinstance(verify, str) else None,
    )
    resp = pool.request(
        "POST", url, body=payload, headers=dict(request.headers.items()), retries=False,
        timeout=urllib3.Timeout(connect=10, read=60),
    )
    return resp.status, resp.data.decode("utf-8", "replace")


def _echo(ctx, url: str, sent: str, extra: dict | None = None) -> dict:
    """POST through the gateway and return the interceptor's description of its input."""
    status, text = _signed_post(ctx, url, sent.encode("utf-8"), extra)
    for attempt in range(6):
        # The gateway role's grant may still be propagating on the first calls.
        if status != 403 or ctx.time_left() is not None and ctx.time_left() < 60:
            break
        time.sleep(min(2 ** attempt, 10))
        status, text = _signed_post(ctx, url, sent.encode("utf-8"), extra)
    assert status == 200, f"POST through the gateway returned HTTP {status}: {text[:400]!r}"
    try:
        return json.loads(text)
    except ValueError as exc:
        raise AssertionError(f"the target answered with a body that is not JSON: {text[:400]!r}") from exc


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REQUEST interceptor on an HTTP passthrough target gets interceptorInputVersion "1.0" with an
    `http` section: the routed path, POST and the caller's body in base64; headers are absent with
    passRequestHeaders false and carry the caller's own header once it is updated to true.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")

    fn_role = ctx.unique_name("sim2real-xsvc-icpt-fn-")[:64]
    gw_role = ctx.unique_name("sim2real-xsvc-icpt-gw-")[:64]
    interceptor_name = ctx.unique_name("sim2real-xsvc-icpt-in-")[:64]
    target_fn_name = ctx.unique_name("sim2real-xsvc-icpt-tg-")[:64]

    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    gw_role_arn = iam.create_role(
        RoleName=gw_role,
        AssumeRolePolicyDocument=_trust("bedrock-agentcore.amazonaws.com", ctx.account),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=gw_role), "NoSuchEntity"))

    interceptor_arn = _make_function(
        ctx, lam, logs, interceptor_name, fn_role_arn, _INTERCEPTOR_SOURCE
    )
    target_arn = _make_function(ctx, lam, logs, target_fn_name, fn_role_arn, _TARGET_SOURCE)
    function_url = lam.create_function_url_config(
        FunctionName=target_fn_name, AuthType="AWS_IAM"
    )["FunctionUrl"]
    ctx.on_cleanup(
        _undo(
            lambda: lam.delete_function_url_config(FunctionName=target_fn_name),
            "ResourceNotFoundException",
        )
    )

    iam.put_role_policy(
        RoleName=gw_role,
        PolicyName="invoke-own-functions",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": [interceptor_arn, target_arn],
                    },
                    {"Effect": "Allow", "Action": "lambda:InvokeFunctionUrl", "Resource": target_arn},
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _undo(
            lambda: iam.delete_role_policy(RoleName=gw_role, PolicyName="invoke-own-functions"),
            "NoSuchEntity",
        )
    )
    # fixed-wait: IAM propagation of the new gateway role and its inline policy.
    time.sleep(10)

    def interceptors(pass_headers: bool) -> list:
        return [
            {
                "interceptor": {"lambda": {"arn": interceptor_arn}},
                "interceptionPoints": ["REQUEST"],
                "inputConfiguration": {"passRequestHeaders": pass_headers},
            }
        ]

    gateway_name = ("s2rgw" + uuid.uuid4().hex)[:40]
    gateway = control.create_gateway(
        name=gateway_name,
        roleArn=gw_role_arn,
        authorizerType="AWS_IAM",
        interceptorConfigurations=interceptors(False),
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(
        lambda: _remove(
            lambda: control.get_gateway(gatewayIdentifier=gateway_id),
            lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
            f"gateway {gateway_id}",
        )
    )
    ready = _settle(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}",
        _left(ctx, 240.0),
    )
    assert ready["status"] == "READY", (
        f"gateway settled at {ready['status']!r}: {ready.get('statusReasons')!r}"
    )

    target_name = "echo" + uuid.uuid4().hex[:10]
    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=target_name,
        targetConfiguration={
            "http": {"passthrough": {"endpoint": function_url.rstrip("/"), "protocolType": "CUSTOM"}}
        },
        credentialProviderConfigurations=[
            {
                "credentialProviderType": "GATEWAY_IAM_ROLE",
                "credentialProvider": {
                    "iamCredentialProvider": {"service": "lambda", "region": ctx.region}
                },
            }
        ],
    )["targetId"]
    ctx.on_cleanup(
        lambda: _remove(
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
            lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
            f"gateway target {target_id}",
        )
    )
    target = _settle(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        f"gateway target {target_id}",
        _left(ctx, 240.0),
    )
    assert target["status"] == "READY", (
        f"gateway target settled at {target['status']!r}: {target.get('statusReasons')!r}"
    )

    gateway_url = ready.get("gatewayUrl") or gateway.get("gatewayUrl")
    assert gateway_url, f"the gateway published no gatewayUrl: {sorted(ready)!r}"
    base = ctx.endpoint_url(gateway_url.split("/mcp")[0].rstrip("/"))
    url = f"{base}/{target_name}/echo"
    sent = json.dumps({"note": f"carried-{uuid.uuid4().hex[:12]}"})

    marker_header = "x-caller-note"
    marker = {marker_header: f"m-{uuid.uuid4().hex[:12]}"}
    seen = _echo(ctx, url, sent, marker)

    assert seen.get("version") == "1.0", (
        f"interceptorInputVersion was {seen.get('version')!r}, expected '1.0'"
    )
    assert seen.get("sections") == ["http"], (
        f"the interceptor input carried sections {seen.get('sections')!r}, expected ['http']"
    )
    assert seen.get("path") == f"/{target_name}/echo", (
        f"gatewayRequest.path was {seen.get('path')!r}, expected {f'/{target_name}/echo'!r}"
    )
    assert seen.get("method") == "POST", f"gatewayRequest.httpMethod was {seen.get('method')!r}"
    assert seen.get("headerNames") is None, (
        f"gatewayRequest carried headers {seen.get('headerNames')!r} with passRequestHeaders false"
    )
    assert seen.get("bodyText") == sent, (
        f"the base64 body decoded to {seen.get('bodyText')!r}, expected the caller's {sent!r}"
    )

    # Positive control for the absent headers: the same interceptor with passRequestHeaders true.
    control.update_gateway(
        gatewayIdentifier=gateway_id,
        name=gateway_name,
        roleArn=gw_role_arn,
        authorizerType="AWS_IAM",
        interceptorConfigurations=interceptors(True),
    )
    updated = _settle(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}",
        _left(ctx, 240.0),
    )
    assert updated["status"] == "READY", (
        f"updated gateway settled at {updated['status']!r}: {updated.get('statusReasons')!r}"
    )
    applied = [c["inputConfiguration"]["passRequestHeaders"] for c in updated["interceptorConfigurations"]]
    assert applied == [True], f"GetGateway reported passRequestHeaders {applied!r} after the update"

    resent = json.dumps({"note": f"carried-{uuid.uuid4().hex[:12]}"})
    again = _echo(ctx, url, resent, marker)
    names = [n.lower() for n in again.get("headerNames") or []]
    assert marker_header in names, (
        f"with passRequestHeaders true the interceptor saw header names {names!r}, "
        f"expected the caller's {marker_header!r} among them"
    )
    assert again.get("version") == "1.0", (
        f"interceptorInputVersion was {again.get('version')!r} after the update, expected '1.0'"
    )
    assert again.get("bodyText") == resent, (
        f"the base64 body decoded to {again.get('bodyText')!r}, expected the caller's {resent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
