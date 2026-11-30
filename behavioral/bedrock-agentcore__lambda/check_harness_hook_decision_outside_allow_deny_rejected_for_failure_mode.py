"""harness-hook-decision-outside-allow-deny-rejected-for-failure-mode."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-hook-decision-outside-allow-deny-rejected-for-failure-mode"
GROUP = "harness-hooks"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_MODEL = "amazon.nova-micro-v1:0"
_GEOS = {"us": "us", "eu": "eu", "ap": "apac"}
_HOOK = "screen_prompt"

# The prompt picks the answer: a valid deny, or a decision value outside allow and deny.
_HOOK_SOURCE = """
def handler(event, context):
    messages = (event.get("context") or {}).get("messages") or []
    text = ""
    if messages:
        blocks = messages[-1].get("content") or []
        text = blocks[0].get("text", "") if blocks else ""
    if "hold" in text:
        return {"decision": "deny", "reason": "held:" + text.split()[-1]}
    return {"decision": "maybe", "reason": "unsure:" + text.split()[-1]}
"""


def _budget(ctx, want_s: float, floor_s: float = 20.0) -> float:
    """A wait no longer than the runner allows, never below the floor."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(floor_s, min(want_s, left - 90.0))


def _gone(undo, *codes):
    """A cleanup whose failure raises unless the error is the resource's own not-found."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _profile(region: str) -> str:
    """The cross-Region inference profile of the run Region's geography for the model."""
    return f"{_GEOS[region.split('-')[0]]}.{_MODEL}"


def _runtime_policy(region: str, account: str, fn_arn: str) -> str:
    """What the harness runtime needs: the hook, the model, its own logs and tokens."""
    logs = f"arn:aws:logs:{region}:{account}:log-group:/aws/bedrock-agentcore/runtimes/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
            {"Effect": "Allow",
             "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
             "Resource": [f"arn:aws:bedrock:{region}:{account}:inference-profile/{_profile(region)}",
                          f"arn:aws:bedrock:*::foundation-model/{_MODEL}"]},
            {"Effect": "Allow",
             "Action": ["ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:DescribeLogStreams"],
             "Resource": logs},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{logs}:log-stream:*"},
            {"Effect": "Allow",
             "Action": ["bedrock-agentcore:GetWorkloadAccessToken",
                        "bedrock-agentcore:GetWorkloadAccessTokenForJWT"],
             "Resource": "*"},
        ],
    })


def _purge_groups(logs, prefix: str, budget_s: float) -> None:
    """Delete every log group under the harness runtime prefix until three reads find none."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
        names = [g["logGroupName"] for page in pages for g in page["logGroups"]]
        clean = 0 if names else clean + 1
        for name in names:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log groups under {prefix!r} still returning: {names!r}")
            time.sleep(2)


def _hook_function(ctx, lam, role_arn: str) -> str:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", _HOOK_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-hook-fn-")[:64]
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="fn.handler",
                Code={"ZipFile": raw.getvalue()}, Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A fresh execution role is not assumable at once; nothing else is retried.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2**attempt, 10))
    assert arn, f"CreateFunction never accepted the new execution role for {name!r}"
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _create_harness(ctx, ctl, args: dict) -> dict:
    """CreateHarness, retried only while the new execution role fails validation."""
    for attempt in range(10):
        try:
            return ctl.create_harness(**args)["harness"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or not err["Message"].startswith(
                "Role validation failed"
            ):
                raise
            if _time_left(ctx, 600.0) < 300.0:
                raise
            time.sleep(min(2**attempt, 15))
    raise AssertionError("CreateHarness kept refusing the new execution role")


def _await_ready(ctl, harness_id: str, budget_s: float) -> dict:
    end = time.monotonic() + budget_s
    while True:
        h = ctl.get_harness(harnessId=harness_id)["harness"]
        if h["status"] == "READY":
            return h
        if h["status"] in ("CREATE_FAILED", "UPDATE_FAILED"):
            raise AssertionError(f"harness reached {h['status']}: {h.get('failureReason')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"harness still {h['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_harness(ctl, harness_id: str, budget_s: float) -> None:
    """Delete the harness and wait until GetHarness answers not-found."""
    # DeleteHarness on a harness that is gone answers AccessDenied, so read first.
    try:
        ctl.get_harness(harnessId=harness_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ctl.delete_harness(harnessId=harness_id)
    end = time.monotonic() + budget_s
    while True:
        try:
            h = ctl.get_harness(harnessId=harness_id)["harness"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if h["status"] == "DELETE_FAILED" or time.monotonic() > end:
            raise AssertionError(f"harness delete stuck at {h['status']!r}: {h.get('failureReason')!r}")
        time.sleep(2)


def _invoke(rt, harness_arn: str, prompt: str) -> list:
    out = rt.invoke_harness(
        harnessArn=harness_arn,
        runtimeSessionId=str(uuid.uuid4()),
        messages=[{"role": "user", "content": [{"text": prompt}]}],
    )
    return list(out["stream"])


def _graded_legs(rt, harness_arn: str) -> None:
    """A valid deny stops the turn; an invalid decision falls back to failureMode allow."""
    # Control: the hook's valid deny is honoured, so the hook really is consulted.
    held_word = uuid.uuid4().hex[:8]
    held = _invoke(rt, harness_arn, f"please hold {held_word}")
    held_hooks = [e["hookEvent"] for e in held if "hookEvent" in e]
    held_stops = [e["messageStop"].get("stopReason") for e in held if "messageStop" in e]
    assert [(h.get("name"), h.get("decision"), h.get("reason")) for h in held_hooks] == [
        (_HOOK, "deny", f"held:{held_word}")
    ], f"the valid deny should surface as one hookEvent, got {held_hooks!r}"
    assert held_stops == ["hook_stopped"], f"the valid deny stopped with {held_stops!r}"

    # The invalid decision: failureMode allow applies, and the model turn runs to its end.
    loose_word = uuid.uuid4().hex[:8]
    loose = _invoke(rt, harness_arn, f"say ok {loose_word}")
    loose_hooks = [e["hookEvent"] for e in loose if "hookEvent" in e]
    loose_stops = [e["messageStop"].get("stopReason") for e in loose if "messageStop" in e]
    kinds = [k for e in loose for k in e]
    assert [(h.get("name"), h.get("decision")) for h in loose_hooks] == [(_HOOK, "allow")], (
        f"an invalid decision should resolve to the failureMode allow, got {loose_hooks!r}"
    )
    assert "hook_stopped" not in loose_stops and loose_stops, (
        f"the invocation should run past the hook, stop reasons {loose_stops!r}, kinds {kinds!r}"
    )
    deltas = [e for e in loose if "contentBlockDelta" in e]
    assert deltas, f"the allowed invocation streamed no model content; event kinds {kinds!r}"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Lambda hook answer whose decision is neither allow nor deny is invalid: the harness
    applies the hook's failureMode (allow) and runs, while a valid deny from it still stops.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-lifecycle-hooks.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    rt = ctx.client("bedrock-agentcore", config=Config(read_timeout=180, retries={"max_attempts": 1}))

    fn_role = ctx.unique_name("sim2real-xsvc-hook-fn-")[:64]
    fn_role_arn = iam.create_role(
        RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    hk_role = ctx.unique_name("sim2real-xsvc-hook-rt-")[:64]
    hk_role_arn = iam.create_role(
        RoleName=hk_role, AssumeRolePolicyDocument=_trust("bedrock-agentcore.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=hk_role), "NoSuchEntity"))

    fn_arn = _hook_function(ctx, lam, fn_role_arn)
    iam.put_role_policy(RoleName=hk_role, PolicyName="runtime",
                        PolicyDocument=_runtime_policy(ctx.region, ctx.account, fn_arn))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=hk_role, PolicyName="runtime"),
                         "NoSuchEntity"))

    harness_name = ("sim2real_" + uuid.uuid4().hex[:12])
    # The runtime writes its own log group, which DeleteHarness leaves behind.
    ctx.on_cleanup(lambda: _purge_groups(
        logs, f"/aws/bedrock-agentcore/runtimes/harness_{harness_name}-", _budget(ctx, 120.0)))
    harness = _create_harness(ctx, ctl, {
        "harnessName": harness_name,
        "executionRoleArn": hk_role_arn,
        "model": {"bedrockModelConfig": {"modelId": _profile(ctx.region)}},
        "systemPrompt": [{"text": "Reply with one short word."}],
        "maxTokens": 64,
        "memory": {"disabled": {}},
        "hooks": [{"beforeInvocation": {"name": _HOOK, "target": {"lambda": {
            "arn": fn_arn, "timeoutSeconds": 30, "failureMode": "allow"}}}}],
        "tags": {"sim2real": CHECK},
    })
    harness_id = harness["harnessId"]
    ctx.on_cleanup(lambda: _delete_harness(ctl, harness_id, _budget(ctx, 600.0, 60.0)))

    # A harness deletes over minutes, longer than teardown allows, so it is deleted here.
    try:
        harness = _await_ready(ctl, harness_id, _budget(ctx, 600.0))
        _graded_legs(rt, harness["arn"])
    finally:
        _delete_harness(ctl, harness_id, _budget(ctx, 600.0, 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
