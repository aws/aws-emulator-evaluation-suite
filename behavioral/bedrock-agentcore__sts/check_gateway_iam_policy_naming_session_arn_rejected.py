"""gateway-iam-policy-naming-session-arn-rejected."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-iam-policy-naming-session-arn-rejected"
GROUP = "gateway-iam-principal"
SERVICES = ["bedrock-agentcore", "sts"]

_PROTOCOL = "2025-03-26"
_PLAIN = "stampLedger"
_SEALED = "sealLedger"

# The function records every call it serves as a tag on itself, so whether a call reached the
# tool is read through the Lambda API, independent of the gateway's answer.
_SOURCE = '''
import hashlib

import boto3

_client = boto3.client("lambda")


def handle(event, context):
    marker = str(event.get("marker", "unset"))
    _client.tag_resource(Resource=context.invoked_function_arn, Tags={"hit-" + marker: "1"})
    return {"marker": marker, "digest": hashlib.sha256(marker.encode()).hexdigest()[:16]}
'''


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway policy whose principal is the full assumed-role session ARN never matches that very
    session, so its tool call is denied by default; rewritten without the session name, it is served.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/example-policies-principal.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sts = ctx.client("sts")
    ctl = ctx.client("bedrock-agentcore-control")

    fn_arn = _make_function(ctx, iam, lam, logs)
    partition = fn_arn.split(":")[1]

    engine_name = ctx.unique_name("sim2real_xsvc_spe_").replace("-", "_")
    engine = ctl.create_policy_engine(name=engine_name, tags={"sim2real": CHECK})
    engine_id, engine_arn = engine["policyEngineId"], engine["policyEngineArn"]
    ctx.on_cleanup(lambda e=engine_id: _settle_and_delete(
        lambda: ctl.get_policy_engine(policyEngineId=e),
        lambda: ctl.delete_policy_engine(policyEngineId=e), "policy engine"))
    _wait_status(ctx, lambda: ctl.get_policy_engine(policyEngineId=engine_id), "ACTIVE",
                 {"CREATE_FAILED"}, "policy engine")

    gw_name = ctx.unique_name("sim2real-xsvc-sgw-")
    service_role = _service_role(ctx, iam, fn_arn, gw_name, engine_arn, partition)
    gw = _make_gateway(ctl, gw_name, service_role, engine_arn)
    gw_id, gw_arn = gw["gatewayId"], gw["gatewayArn"]
    ctx.on_cleanup(lambda g=gw_id: _drop_gateway(ctl, g))
    _wait_status(ctx, lambda: ctl.get_gateway(gatewayIdentifier=gw_id), "READY",
                 {"FAILED", "UPDATE_UNSUCCESSFUL"}, "gateway")
    target = ctx.unique_name("sim2real-xsvc-stg-")
    _make_target(ctx, ctl, gw_id, target, fn_arn)

    caller = _caller_role(ctx, iam, gw_arn, partition, "sim2real-xsvc-snc-")
    session = _session(ctx, sts, partition, caller, ctx.unique_name("ledger"))
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller}/{session['session']}"
    role_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller}"
    assert session["arn"] == session_arn, (
        f"AssumeRole returned {session['arn']!r}, expected {session_arn!r}")

    plain, sealed = f"{target}___{_PLAIN}", f"{target}___{_SEALED}"
    # The session-named policy is made first, so serving the later one shows both are in force.
    sealed_id = _add_policy(ctx, ctl, engine_id, "sim2real_session_named_", session_arn, sealed,
                            gw_arn)
    _add_policy(ctx, ctl, engine_id, "sim2real_role_named_", role_arn, plain, gw_arn)

    url = ctx.endpoint_url(gw["gatewayUrl"]).rstrip("/")
    url = url if url.endswith("/mcp") else url + "/mcp"

    plain_mark = ctx.unique_name("p").replace("-", "")
    reply = _call_until_served(ctx, url, session, plain, plain_mark)
    _assert_tool_answer(reply, plain_mark, "the role-named tool")

    denied_mark = ctx.unique_name("d").replace("-", "")
    refused = _call_past_iam(ctx, url, session, sealed, denied_mark)
    got = (refused.get("result"), refused.get("error"))
    want = (None, {"code": -32002, "message": (
        "Tool Execution Denied: Tool call not allowed due to policy enforcement "
        "[No policy applies to the request (denied by default).]")})
    assert got == want, f"the session-named policy's tool answered {got!r}, expected {want!r}"

    ctl.update_policy(policyEngineId=engine_id, policyId=sealed_id,
                      validationMode="IGNORE_ALL_FINDINGS",
                      definition={"policy": {"statement": _statement(role_arn, sealed, gw_arn)}})
    _wait_status(ctx, lambda: ctl.get_policy(policyEngineId=engine_id, policyId=sealed_id),
                 "ACTIVE", {"UPDATE_FAILED"}, "updated policy")
    restored_mark = ctx.unique_name("r").replace("-", "")
    reply = _call_until_served(ctx, url, session, sealed, restored_mark)
    _assert_tool_answer(reply, restored_mark, "the tool once its policy names the role")

    held = _tags_with(ctx, lam, fn_arn, f"hit-{restored_mark}")
    assert held.get(f"hit-{plain_mark}") == "1", (
        f"the role-named tool's call left no record on the function: {sorted(held)!r}")
    assert f"hit-{denied_mark}" not in held, (
        f"the denied call still reached the function: {sorted(held)!r}")


def _statement(principal, tool, gw_arn):
    """A permit for one IAM principal on one tool of the gateway."""
    return (f'permit (principal == AgentCore::IamEntity::"{principal}", '
            f'action == AgentCore::Action::"{tool}", '
            f'resource == AgentCore::Gateway::"{gw_arn}");')


def _add_policy(ctx, ctl, engine_id, prefix, principal, tool, gw_arn):
    """Create one permit in the engine, register its delete and wait until it is ACTIVE."""
    made = ctl.create_policy(
        policyEngineId=engine_id, name=ctx.unique_name(prefix).replace("-", "_"),
        validationMode="IGNORE_ALL_FINDINGS",
        definition={"policy": {"statement": _statement(principal, tool, gw_arn)}})
    pid = made["policyId"]
    ctx.on_cleanup(lambda p=pid: _drop_policy(ctl, engine_id, p))
    _wait_status(ctx, lambda: ctl.get_policy(policyEngineId=engine_id, policyId=pid),
                 "ACTIVE", {"CREATE_FAILED"}, "policy")
    return pid


def _assert_tool_answer(reply, marker, who):
    """The gateway relays the function's own answer, whose digest the check recomputes."""
    result = reply["result"]
    body = json.loads(result["content"][0]["text"])
    want = {"marker": marker, "digest": hashlib.sha256(marker.encode()).hexdigest()[:16]}
    assert body == want, f"{who} got {body!r} from the tool, expected {want!r}"


def _session(ctx, sts, partition, role, session_name):
    """Credentials of ``role`` under ``session_name``, retried while the new role settles."""
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role}"
    pause, last = 2.0, None
    for _ in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name,
                                  DurationSeconds=900)
            held = got["Credentials"]
            return {"arn": got["AssumedRoleUser"]["Arn"], "session": session_name,
                    "signer": Credentials(held["AccessKeyId"], held["SecretAccessKey"],
                                          held["SessionToken"])}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc
        time.sleep(pause)
        pause = min(pause * 1.7, 15.0)
    raise AssertionError(f"AssumeRole on the new role {role!r} kept being refused: {last!r}")


def _post(ctx, url, creds, tool, marker):
    """One SigV4-signed tools/call; returns the HTTP status and the decoded JSON-RPC reply."""
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                       "params": {"name": tool, "arguments": {"marker": marker}}}).encode()
    request = AWSRequest(method="POST", url=url, data=body, headers={
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _PROTOCOL,
    })
    SigV4Auth(creds["signer"], "bedrock-agentcore", ctx.region).add_auth(request)
    answer = requests.post(url, data=body, headers=dict(request.headers.items()),
                           verify=ctx.http_verify, timeout=90)
    if answer.status_code != 200:
        return answer.status_code, {"raw": answer.text[:300]}
    text = answer.text.strip()
    if text.startswith("{"):
        return 200, json.loads(text)
    frames = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    assert frames, f"tools/call answered neither JSON nor an SSE data frame: {text[:300]!r}"
    return 200, json.loads(frames[-1])


def _call_until_served(ctx, url, creds, tool, marker):
    """Repeat one call while the role's grant and the new policy take effect; raise if never served."""
    pause, last = 2.0, None
    for _ in range(10):
        status, last = _post(ctx, url, creds, tool, marker)
        if status == 200 and "error" not in last and last.get("result", {}).get("isError") is False:
            return last
        left = ctx.time_left()
        if left is not None and left < pause + 90.0:
            break
        time.sleep(pause)
        pause = min(pause * 1.8, 20.0)
    raise AssertionError(f"session {creds['session']!r} was never served; last reply {last!r}")


def _call_past_iam(ctx, url, creds, tool, marker):
    """Repeat one call only while IAM still refuses the new role (HTTP 403); return the reply."""
    pause = 2.0
    for _ in range(10):
        status, last = _post(ctx, url, creds, tool, marker)
        if status != 403:
            break
        time.sleep(pause)
        pause = min(pause * 1.8, 20.0)
    if status != 200:
        raise AssertionError(f"session {creds['session']!r} got HTTP {status}: {last!r}")
    return last


def _tags_with(ctx, lam, fn_arn, key, *, cap_s=120.0):
    """The function's tags, read every 2 s until ``key`` is among them."""
    stop = time.monotonic() + max(10.0, min(cap_s, (ctx.time_left() or cap_s) - 60.0))
    while True:
        held = lam.list_tags(Resource=fn_arn)["Tags"]
        if key in held:
            return held
        if time.monotonic() > stop:
            raise AssertionError(f"tag {key!r} never reached the function: {sorted(held)!r}")
        time.sleep(2)


def _wait_status(ctx, read, ready, failed, what, *, cap_s=300.0):
    """Read ``status`` every 2 s until ``ready``; raise on a failed value or the deadline."""
    stop = time.monotonic() + max(15.0, min(cap_s, (ctx.time_left() or cap_s) - 60.0))
    while True:
        got = read()
        if got["status"] == ready:
            return got
        if got["status"] in failed or time.monotonic() > stop:
            raise AssertionError(f"{what} reached {got['status']!r}, expected {ready!r}: "
                                 f"{got.get('statusReasons')!r}")
        time.sleep(2)


def _caller_role(ctx, iam, gw_arn, partition, prefix):
    """A role this account may assume whose only grant is InvokeGateway on the gateway."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "bedrock-agentcore:InvokeGateway", "Resource": gw_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="invoke-gateway",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-gateway"),
        "NoSuchEntity"))
    return name


def _service_role(ctx, iam, fn_arn, gw_name, engine_arn, partition):
    """The gateway's own role: invoke the tool and evaluate the attached engine."""
    name = ctx.unique_name("sim2real-xsvc-igr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    gateways = f"arn:{partition}:bedrock-agentcore:{ctx.region}:{ctx.account}:gateway/{gw_name}-*"
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {"Effect": "Allow", "Action": ["bedrock-agentcore:AuthorizeAction",
                                       "bedrock-agentcore:PartiallyAuthorizeActions"],
         "Resource": [gateways, engine_arn]},
        {"Effect": "Allow", "Action": "bedrock-agentcore:GetPolicyEngine",
         "Resource": engine_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="gateway-work",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="gateway-work"),
        "NoSuchEntity"))
    return arn


def _make_gateway(ctl, name, role_arn, engine_arn):
    """An AWS_IAM MCP gateway enforcing the engine; retried while its new role settles."""
    pause, last = 2.0, None
    for _ in range(8):
        try:
            return ctl.create_gateway(
                name=name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
                policyEngineConfiguration={"arn": engine_arn, "mode": "ENFORCE"},
                tags={"sim2real": CHECK})
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException",
                                                      "AccessDeniedException"):
                raise
            last = exc
        time.sleep(pause)
        pause = min(pause * 1.8, 15.0)
    raise AssertionError(f"CreateGateway kept refusing the new role: {last!r}")


def _make_target(ctx, ctl, gw_id, name, fn_arn):
    """The function as a Lambda target offering both tools; waits for READY."""
    schema = [{"name": tool, "description": "Record one ledger entry.", "inputSchema": {
        "type": "object",
        "properties": {"marker": {"type": "string", "description": "entry label"}},
        "required": ["marker"]}} for tool in (_PLAIN, _SEALED)]
    pause, last = 2.0, None
    for _ in range(8):
        try:
            made = ctl.create_gateway_target(
                gatewayIdentifier=gw_id, name=name,
                targetConfiguration={"mcp": {"lambda": {
                    "lambdaArn": fn_arn, "toolSchema": {"inlinePayload": schema}}}},
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            last = exc
        time.sleep(pause)
        pause = min(pause * 1.8, 15.0)
    else:
        raise AssertionError(f"CreateGatewayTarget kept refusing: {last!r}")
    tid = made["targetId"]
    _wait_status(ctx, lambda: ctl.get_gateway_target(gatewayIdentifier=gw_id, targetId=tid),
                 "READY", {"FAILED", "UPDATE_UNSUCCESSFUL", "SYNCHRONIZE_UNSUCCESSFUL"},
                 "gateway target")


def _drop_policy(ctl, engine_id, pid):
    """Delete a policy and wait until reading it answers not-found."""
    _settle_and_delete(lambda: ctl.get_policy(policyEngineId=engine_id, policyId=pid),
                       lambda: ctl.delete_policy(policyEngineId=engine_id, policyId=pid),
                       "policy")


def _drop_gateway(ctl, gw_id):
    """Delete every target of the gateway, then the gateway, each read back to not-found."""
    try:
        pages = ctl.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gw_id)
        tids = [item["targetId"] for page in pages for item in page.get("items", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in tids:
        _settle_and_delete(
            lambda t=tid: ctl.get_gateway_target(gatewayIdentifier=gw_id, targetId=t),
            lambda t=tid: ctl.delete_gateway_target(gatewayIdentifier=gw_id, targetId=t),
            "gateway target")
    _settle_and_delete(lambda: ctl.get_gateway(gatewayIdentifier=gw_id),
                       lambda: ctl.delete_gateway(gatewayIdentifier=gw_id), "gateway")


def _settle_and_delete(read, delete, what, *, budget_s=240.0):
    """Delete once the resource is in no transitional state, then read until not-found."""
    stop = time.monotonic() + budget_s
    sent, pause = False, 2.0
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and not status.endswith("ING"):
            try:
                delete()
                sent = True
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("ConflictException", "ValidationException"):
                    raise
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {status!r} after {budget_s:.0f}s of deleting")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _make_function(ctx, iam, lam, logs):
    """The ledger function, whose role may only tag the function itself."""
    fn = ctx.unique_name("sim2real-xsvc-ifn-")
    fn_role = ctx.unique_name("sim2real-xsvc-ifr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=fn_role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    iam.put_role_policy(RoleName=fn_role, PolicyName="tag-itself", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": fn_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=fn_role, PolicyName="tag-itself"),
        "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("ledger.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    pause, last = 2.0, None
    for _ in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="ledger.handle", Code={"ZipFile": archive.getvalue()},
                                Timeout=30, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            last = exc
        time.sleep(pause)
        pause = min(pause * 1.8, 15.0)
    else:
        raise AssertionError(f"CreateFunction kept refusing the new role: {last!r}")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn_arn


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
