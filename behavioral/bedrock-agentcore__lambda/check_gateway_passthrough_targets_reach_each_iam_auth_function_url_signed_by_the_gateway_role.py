"""gateway-passthrough-targets-reach-each-iam-auth-function-url-signed-by-the-gateway-role."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.parse
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-passthrough-targets-reach-each-iam-auth-function-url-signed-by-the-gateway-role"
GROUP = "cross-service"
SERVICES = ["bedrock-agentcore", "lambda"]

_AGENT_SOURCE = '''
import base64
import json
import os


def handler(event, context):
    """Answer a function URL request with the variant, path, body and signing caller it saw."""
    caller = ((event.get("requestContext") or {}).get("authorizer") or {}).get("iam") or {}
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode("utf-8")
    seen = {"variant": os.environ["VARIANT"], "path": event.get("rawPath"), "body": body,
            "callerArn": caller.get("userArn"), "callerAccount": caller.get("accountId")}
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps(seen)}
'''


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Two Lambda functions behind AWS_IAM function URLs, each a passthrough target of one gateway,
    each answer their own /<target>/<path> route with a request the gateway signed as its role,
    while the same function URL refuses an unsigned request.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-http-passthrough.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.account

    exec_role_arn = _execution_role(ctx, iam)
    variants = {}
    for variant in ("control", "treatment"):
        name = ctx.unique_name(f"sim2real-xsvc-ab{variant[:4]}-")
        arn, url = _create_agent_function(ctx, awslambda, name, exec_role_arn, variant)
        variants[variant] = {"name": name, "arn": arn, "url": url}

    role_name, gateway_role_arn = _gateway_role(
        ctx, iam, [v["arn"] for v in variants.values()], account)
    gateway_id, origin = _create_gateway(ctx, control, gateway_role_arn)
    for variant, info in variants.items():
        info["target"] = f"{variant}{ctx.unique_name('').replace('-', '')[:8]}"
        _create_passthrough_target(ctx, control, gateway_id, info["target"], info["url"])

    creds = agentcore._request_signer._credentials.get_frozen_credentials()
    caller_prefix = f"arn:aws:sts::{account}:assumed-role/{role_name}/"
    for variant, info in variants.items():
        payload = json.dumps({"session": ctx.unique_name(""), "variant": variant})
        status, text = _signed_post(ctx, f"{origin}/{info['target']}/score", payload, creds)
        assert status == 200, (
            f"POST /<{variant} target>/score through the gateway answered HTTP {status}: "
            f"{text[:300]!r}"
        )
        seen = json.loads(text)
        assert seen["variant"] == variant, (
            f"the {variant} target's route reached the {seen['variant']!r} function"
        )
        assert seen["path"] == "/score", (
            f"the {variant} function URL saw path {seen['path']!r}, expected the forwarded '/score'"
        )
        assert seen["body"] == payload, (
            f"the {variant} function received body {seen['body']!r}, expected {payload!r}"
        )
        assert seen["callerAccount"] == account, (
            f"the {variant} function URL saw a signing account of shape "
            f"{type(seen['callerAccount']).__name__}, expected this account"
        )
        assert (seen["callerArn"] or "").startswith(caller_prefix), (
            f"the {variant} function URL saw caller {seen['callerArn']!r}, expected a session of "
            "the gateway's own role"
        )

    # The function URL itself admits only signed requests, so the gateway's SigV4 is what let the
    # routed calls through.
    direct, direct_text = _unsigned_post(ctx, variants["control"]["url"].rstrip("/") + "/score")
    assert direct == 403, (
        f"an unsigned POST straight to the AWS_IAM function URL answered HTTP {direct}, expected "
        f"403: {direct_text[:300]!r}"
    )


def _budget(ctx, cap_s, floor_s=10.0, reserve_s=45.0):
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - reserve_s))


def _poll(ctx, read, done, *, what, cap_s, step_s=2.0):
    """Read until done(value) holds, raising with the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in time; last read {value!r}")
        time.sleep(step_s)
        value = read()
    return value


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution_role(ctx, iam):
    name = ctx.unique_name("sim2real-xsvc-abfn-")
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
    return arn


def _create_agent_function(ctx, awslambda, name, role_arn, variant):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agent.py", _AGENT_SOURCE)
    params = dict(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="agent.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=15, Tags={"sim2real": CHECK},
        Environment={"Variables": {"VARIANT": variant}},
    )
    deadline = time.monotonic() + _budget(ctx, 90)
    attempt = 0
    while True:
        try:
            arn = awslambda.create_function(**params)["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A just-created execution role is refused until IAM propagates it to Lambda.
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "")
                    or attempt >= 9 or time.monotonic() >= deadline):
                raise
            attempt += 1
            time.sleep(min(2.0 * attempt, 8.0))  # poll-interval: IAM propagation backoff
    ctx.on_cleanup(_teardown(
        lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException"))
    state = _poll(
        ctx, lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"), what=f"function {name} leaving Pending", cap_s=90,
    )
    assert state == "Active", f"function {name} settled in State {state!r}, expected 'Active'"
    url = awslambda.create_function_url_config(FunctionName=name, AuthType="AWS_IAM")["FunctionUrl"]
    ctx.on_cleanup(_teardown(
        lambda: awslambda.delete_function_url_config(FunctionName=name),
        "ResourceNotFoundException"))
    return arn, url


def _gateway_role(ctx, iam, function_arns, account):
    name = ctx.unique_name("sim2real-xsvc-abgw-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunctionUrl", "Resource": function_arns,
             "Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": "AWS_IAM"}}},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": function_arns,
             "Condition": {"Bool": {"lambda:InvokedViaFunctionUrl": "true"}}},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-urls", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-urls"), "NoSuchEntity"))
    return name, arn


def _create_gateway(ctx, control, role_arn):
    """A gateway with no MCP protocol type, which passthrough targets require."""
    name = re.sub(r"[^0-9a-zA-Z]", "", ctx.unique_name("sim2realab"))
    created = control.create_gateway(
        name=name, roleArn=role_arn, authorizerType="AWS_IAM", exceptionLevel="DEBUG",
        tags={"sim2real": CHECK},
    )
    gateway_id = created["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _delete_gateway(control, gid))
    url = created.get("gatewayUrl")
    assert url, f"CreateGateway returned no gatewayUrl: {sorted(created)!r}"
    assert not (problem := ctx.published_url_mismatch(url)), problem
    status = _poll(
        ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED"), what=f"gateway {gateway_id} settling", cap_s=180,
    )
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"
    parts = urllib.parse.urlsplit(ctx.endpoint_url(url))
    return gateway_id, f"{parts.scheme}://{parts.netloc}"


def _create_passthrough_target(ctx, control, gateway_id, target_name, function_url):
    params = dict(
        gatewayIdentifier=gateway_id, name=target_name,
        targetConfiguration={"http": {"passthrough": {
            "endpoint": function_url.rstrip("/"), "protocolType": "CUSTOM"}}},
        credentialProviderConfigurations=[{
            "credentialProviderType": "GATEWAY_IAM_ROLE",
            "credentialProvider": {"iamCredentialProvider": {
                "service": "lambda", "region": ctx.region}},
        }],
    )
    deadline = time.monotonic() + _budget(ctx, 120)
    attempt = 0
    while True:
        try:
            target_id = control.create_gateway_target(**params)["targetId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The gateway role's fresh trust policy or inline grant may not have propagated yet.
            propagating = err["Code"] == "ValidationException" and (
                "AssumeRole" in err.get("Message", "")
                or "role lacks permission" in err.get("Message", ""))
            if not propagating or attempt >= 9 or time.monotonic() >= deadline:
                raise
            attempt += 1
            time.sleep(min(2.0 * attempt, 10.0))  # poll-interval: IAM propagation backoff
    status = _poll(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s in ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"),
        what=f"target {target_id} settling", cap_s=180,
    )
    assert status == "READY", f"gateway target settled at {status!r}, expected 'READY'"
    return target_id


def _gone_or_wait(read_status, delete, what, budget_s):
    """Delete once the resource is out of a transitional status, then wait for not-found."""
    deadline = time.monotonic() + budget_s
    sent = False
    while True:
        try:
            status = read_status()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() >= deadline:
            raise AssertionError(f"teardown: {what} still present (status {status!r})")
        time.sleep(2.0)


def _delete_gateway(control, gateway_id):
    try:
        items = [t["targetId"] for page in control.get_paginator("list_gateway_targets").paginate(
            gatewayIdentifier=gateway_id) for t in page["items"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in items:
        _gone_or_wait(
            lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t)["status"],
            lambda t=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            f"gateway target {tid}", 25,
        )
    _gone_or_wait(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}", 30,
    )


def _http(ctx):
    verify = ctx.http_verify
    if isinstance(verify, str):
        return urllib3.PoolManager(cert_reqs="CERT_REQUIRED", ca_certs=verify)
    return urllib3.PoolManager(cert_reqs="CERT_REQUIRED" if verify else "CERT_NONE")


def _signed_post(ctx, url, payload, creds):
    """POST through the gateway, SigV4-signed for bedrock-agentcore, retrying only while the
    gateway role's fresh trust or grant has not yet propagated."""
    headers = {"content-type": "application/json"}
    deadline = time.monotonic() + _budget(ctx, 90)
    attempt = 0
    while True:
        request = AWSRequest(method="POST", url=url, data=payload.encode(), headers=dict(headers))
        SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
        dial, route = ctx.endpoint_route(url)
        resp = _http(ctx).request("POST", dial, body=payload.encode(),
                                  headers={**dict(request.headers.items()), **route},
                                  retries=False)
        text = resp.data.decode("utf-8", "replace")
        propagating = resp.status == 403 or (
            resp.status == 400 and "role could not be assumed" in text)
        if not propagating or attempt >= 9 or time.monotonic() >= deadline:
            return resp.status, text
        attempt += 1
        time.sleep(min(2.0 * attempt, 8.0))  # poll-interval: IAM propagation backoff


def _unsigned_post(ctx, url):
    dial, route = ctx.endpoint_route(url)
    resp = _http(ctx).request("POST", dial, body=b"{}",
                              headers={"content-type": "application/json", **route},
                              retries=False)
    return resp.status, resp.data.decode("utf-8", "replace")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
