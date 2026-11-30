"""harness-before-invocation-lambda-deny-stops-with-hook-stopped."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-before-invocation-lambda-deny-stops-with-hook-stopped"
GROUP = "harness-hooks"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "lambda"]

# The decision reason is computed from the payload, so it proves the function saw this request.
_GATE_SOURCE = """
def gate(event, context):
    messages = (event.get("context") or {}).get("messages") or []
    text = ""
    if messages:
        blocks = messages[-1].get("content") or []
        if blocks:
            text = blocks[0].get("text", "")
    return {
        "decision": "deny",
        "reason": "|".join([str(event.get("event")), str(event.get("name")), text[::-1]]),
    }
"""
_MODEL = "amazon.nova-micro-v1:0"


def _trust(service: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _harness_policy(region: str, account: str, fn_arn: str) -> str:
    """The hook grant plus what the harness runtime needs to start and log."""
    logs_base = f"arn:aws:logs:{region}:{account}:log-group:/aws/bedrock-agentcore/runtimes/*"
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
                {
                    "Effect": "Allow",
                    "Action": ["ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken"],
                    "Resource": "*",
                },
                {
                    "Effect": "Allow",
                    "Action": ["logs:CreateLogGroup", "logs:DescribeLogStreams"],
                    "Resource": logs_base,
                },
                {
                    "Effect": "Allow",
                    "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                    "Resource": f"{logs_base}:log-stream:*",
                },
                {
                    "Effect": "Allow",
                    "Action": [
                        "bedrock-agentcore:GetWorkloadAccessToken",
                        "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
                    ],
                    "Resource": "*",
                },
            ],
        }
    )


def _gone_ok(undo, *codes: str):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _clear_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three consecutive reads miss it; raise if it never settles."""
    finish = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        if any(
            g["logGroupName"] == name
            for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        ):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > finish:
                raise AssertionError(f"{name!r} reappeared for {budget_s}s")
            time.sleep(2)


def _reap_runtime_logs(logs, prefix: str, budget_s: float = 120.0) -> None:
    """Delete every log group under the harness's own runtime prefix until none returns."""
    finish = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
        found = [g["logGroupName"] for p in pages for g in p["logGroups"]]
        if found:
            misses = 0
            for name in found:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > finish:
                raise AssertionError(f"runtime log groups under {prefix!r} kept reappearing")
            time.sleep(2)


def _gate_zip() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as zf:
        zf.writestr("gate.py", _GATE_SOURCE)
    return raw.getvalue()


def _gate_function(lam, name: str, role_arn: str) -> str:
    for n in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="gate.gate",
                Code={"ZipFile": _gate_zip()},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** n, 10))
    raise AssertionError("the hook function's role never became assumable")


def _role_usable(ctl, name: str, role_arn: str, fn_arn: str) -> None:
    """Wait until CreateHarness gets past role validation, using a request it always refuses.

    Two hooks sharing one name are refused after the role check, so no harness is created.
    """
    target = {"lambda": {"arn": fn_arn}}
    probe = [
        {"beforeInvocation": {"name": "probe", "target": target}},
        {"afterInvocation": {"name": "probe", "target": target}},
    ]
    for n in range(10):
        try:
            made = ctl.create_harness(
                harnessName=name,
                executionRoleArn=role_arn,
                model={"bedrockModelConfig": {"modelId": _MODEL}},
                hooks=probe,
            )
        except ClientError as exc:
            if not exc.response["Error"]["Message"].startswith("Role validation failed"):
                return
            time.sleep(min(2 ** n, 15))
            continue
        ctl.delete_harness(harnessId=made["harness"]["harnessId"])
        raise AssertionError("a harness with duplicate hook names was created, then deleted")
    raise AssertionError("CreateHarness kept failing role validation for the new role")


def _wait_harness(ctl, harness_id: str, budget_s: float = 600.0) -> dict:
    end = time.monotonic() + budget_s
    while True:
        h = ctl.get_harness(harnessId=harness_id)["harness"]
        if h["status"] == "READY":
            return h
        if h["status"] in ("CREATE_FAILED", "UPDATE_FAILED"):
            raise AssertionError(f"harness reached {h['status']}: {h.get('failureReason')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"harness still {h['status']!r} after {budget_s}s")
        time.sleep(2)


def _delete_harness(ctl, harness_id: str, budget_s: float = 600.0) -> None:
    """Delete the harness and poll until GetHarness reports it gone."""
    try:
        ctl.delete_harness(harnessId=harness_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + budget_s
    while True:
        try:
            h = ctl.get_harness(harnessId=harness_id)["harness"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if h["status"] == "DELETE_FAILED":
            raise AssertionError(f"harness delete failed: {h.get('failureReason')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"harness still {h['status']!r} {budget_s}s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A before_invocation Lambda hook that denies stops InvokeHarness with stopReason hook_stopped,
    and the stream's hookEvent carries the deny decision and the reason the function computed.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-lifecycle-hooks.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    rt = ctx.client(
        "bedrock-agentcore", config=Config(read_timeout=180, retries={"max_attempts": 1})
    )

    fn_role = ctx.unique_name("sim2real-xsvc-hkfn-role-")
    harness_role = ctx.unique_name("sim2real-xsvc-hk-role-")
    fn = ctx.unique_name("sim2real-xsvc-hkgate-")
    harness_name = ctx.unique_name("sim2real_hk_").replace("-", "_")[:40]
    hook_name = "screen_request"

    harness_role_arn = iam.create_role(
        RoleName=harness_role,
        AssumeRolePolicyDocument=_trust("bedrock-agentcore.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=harness_role), "NoSuchEntity"))
    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _gate_function(lam, fn, fn_role_arn)
    ctx.on_cleanup(
        _gone_ok(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    iam.put_role_policy(
        RoleName=harness_role,
        PolicyName="harness-runtime",
        PolicyDocument=_harness_policy(ctx.region, ctx.account, fn_arn),
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: iam.delete_role_policy(RoleName=harness_role, PolicyName="harness-runtime"),
            "NoSuchEntity",
        )
    )

    hooks = [
        {
            "beforeInvocation": {
                "name": hook_name,
                "target": {"lambda": {"arn": fn_arn, "timeoutSeconds": 30, "failureMode": "allow"}},
            }
        }
    ]
    _role_usable(ctl, harness_name, harness_role_arn, fn_arn)
    # fixed-wait: IAM propagation; the runtime re-validates the role after CreateHarness returns.
    time.sleep(15)
    # The harness runtime writes its own log group, which DeleteHarness leaves behind.
    runtime_logs = f"/aws/bedrock-agentcore/runtimes/harness_{harness_name}-"
    ctx.on_cleanup(lambda: _reap_runtime_logs(logs, runtime_logs))
    created = ctl.create_harness(
        harnessName=harness_name,
        executionRoleArn=harness_role_arn,
        model={"bedrockModelConfig": {"modelId": _MODEL}},
        hooks=hooks,
        tags={"sim2real": CHECK},
    )["harness"]
    harness_id = created["harnessId"]
    ctx.on_cleanup(lambda: _delete_harness(ctl, harness_id))
    harness = _wait_harness(ctl, harness_id)

    prompt = f"screen {uuid.uuid4().hex[:8]} please"
    out = rt.invoke_harness(
        harnessArn=harness["arn"],
        runtimeSessionId=str(uuid.uuid4()),
        messages=[{"role": "user", "content": [{"text": prompt}]}],
    )
    events = [e for e in out["stream"]]
    kinds = [k for e in events for k in e]

    hook_events = [e["hookEvent"] for e in events if "hookEvent" in e]
    mine = [h for h in hook_events if h.get("name") == hook_name]
    assert len(mine) == 1, f"expected one hookEvent for the hook, stream event kinds were {kinds!r}"
    assert mine[0].get("type") == "before_invocation", f"hookEvent type was {mine[0].get('type')!r}"
    assert mine[0].get("decision") == "deny", f"hookEvent decision was {mine[0].get('decision')!r}"
    want_reason = f"before_invocation|{hook_name}|{prompt[::-1]}"
    assert mine[0].get("reason") == want_reason, (
        f"hookEvent reason was {mine[0].get('reason')!r}, expected {want_reason!r}"
    )

    stops = [e["messageStop"] for e in events if "messageStop" in e]
    assert [s.get("stopReason") for s in stops] == ["hook_stopped"], (
        f"messageStop events carried stop reasons {[s.get('stopReason') for s in stops]!r}"
    )
    deltas = [e for e in events if "contentBlockDelta" in e]
    assert deltas == [], f"the denied invocation still streamed {len(deltas)} content deltas"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
