"""gateway-http-target-response-interceptor-body-null-under-response-body-filter."""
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

CHECK = "gateway-http-target-response-interceptor-body-null-under-response-body-filter"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

# In "report" mode the interceptor replaces the response with what it was handed; in "keep" mode it
# overrides only the status and returns a null body.
_INTERCEPTOR_SOURCE = """
import base64
import json


def handle(event, context):
    section = event.get("http") or {}
    raw_request = (section.get("gatewayRequest") or {}).get("body")
    mode = json.loads(base64.b64decode(raw_request)).get("mode") if raw_request else None
    response = section.get("gatewayResponse") or {}
    if mode == "keep":
        return {
            "interceptorOutputVersion": "1.0",
            "http": {"transformedGatewayResponse": {"statusCode": 202, "body": None}},
        }
    raw = response.get("body")
    summary = {
        "bodyIsNull": raw is None,
        "bodyText": base64.b64decode(raw).decode("utf-8") if isinstance(raw, str) else None,
        "statusCode": response.get("statusCode"),
    }
    encoded = base64.b64encode(json.dumps(summary).encode("utf-8")).decode("ascii")
    return {
        "interceptorOutputVersion": "1.0",
        "http": {"transformedGatewayResponse": {"statusCode": 200, "body": encoded}},
    }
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


def _signed_post(ctx, url: str, payload: bytes) -> tuple[int, str]:
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(
        method="POST", url=url, data=payload, headers={"content-type": "application/json"}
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With RESPONSE_BODY excluded, an HTTP target's RESPONSE interceptor gets a null body and a null
    body it returns keeps the target's body; without the filter it gets the target's body in base64.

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

    gateway_name = ("s2rgw" + uuid.uuid4().hex)[:40]
    filtered = {
        "interceptor": {"lambda": {"arn": interceptor_arn}},
        "interceptionPoints": ["RESPONSE"],
        "inputConfiguration": {
            "passRequestHeaders": False,
            "payloadFilter": {"exclude": [{"field": "RESPONSE_BODY"}]},
        },
    }
    gateway = control.create_gateway(
        name=gateway_name,
        roleArn=gw_role_arn,
        authorizerType="AWS_IAM",
        interceptorConfigurations=[filtered],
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
    note = f"carried-{uuid.uuid4().hex[:12]}"

    def post(mode: str) -> tuple[int, str, str]:
        sent = json.dumps({"mode": mode, "note": note})
        status, text = _signed_post(ctx, url, sent.encode("utf-8"))
        for attempt in range(6):
            # The gateway role's grant may still be propagating on the first calls.
            if status != 403:
                break
            time.sleep(min(2 ** attempt, 10))
            status, text = _signed_post(ctx, url, sent.encode("utf-8"))
        return status, text, sent

    def report(mode: str) -> tuple[dict, str]:
        status, text, sent = post(mode)
        assert status == 200, f"POST through the gateway returned HTTP {status}: {text[:400]!r}"
        try:
            return json.loads(text), sent
        except ValueError as exc:
            raise AssertionError(f"the interceptor's answer is not JSON: {text[:400]!r}") from exc

    seen, _ = report("report")
    assert seen.get("statusCode") == 200, (
        f"the interceptor saw target status {seen.get('statusCode')!r}, expected 200"
    )
    assert seen.get("bodyIsNull") is True, (
        f"with RESPONSE_BODY excluded the interceptor still got a body: {seen.get('bodyText')!r}"
    )

    status, text, sent = post("keep")
    assert status == 202, (
        f"the interceptor's statusCode override gave HTTP {status}, expected 202: {text[:300]!r}"
    )
    assert text == sent, (
        f"a null body from the interceptor should keep the target's body {sent!r}, got {text[:300]!r}"
    )

    control.update_gateway(
        gatewayIdentifier=gateway_id,
        name=gateway_name,
        roleArn=gw_role_arn,
        authorizerType="AWS_IAM",
        interceptorConfigurations=[
            {**filtered, "inputConfiguration": {"passRequestHeaders": False}}
        ],
    )
    updated = _settle(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id} after its update",
        _left(ctx, 240.0),
    )
    assert updated["status"] == "READY", (
        f"gateway settled at {updated['status']!r} after its update: {updated.get('statusReasons')!r}"
    )
    stop = time.monotonic() + _left(ctx, 90.0)
    while True:
        # The unfiltered configuration reaches the data plane some time after READY.
        unfiltered, sent = report("report")
        if unfiltered.get("bodyIsNull") is False or time.monotonic() > stop:
            break
        time.sleep(2)
    assert unfiltered.get("bodyIsNull") is False, (
        "after the filter was removed the interceptor still got a null response body"
    )
    assert unfiltered.get("bodyText") == sent, (
        f"without the filter the body decoded to {unfiltered.get('bodyText')!r}, "
        f"expected the target's {sent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
