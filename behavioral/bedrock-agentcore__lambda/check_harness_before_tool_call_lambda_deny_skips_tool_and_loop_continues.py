"""harness-before-tool-call-lambda-deny-skips-tool-and-loop-continues."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-before-tool-call-lambda-deny-skips-tool-and-loop-continues"
GROUP = "harness-hooks"
SERVICES = ["bedrock-agentcore", "lambda"]

_MODEL = "amazon.nova-micro-v1:0"
# The model is served on demand only through its geography's cross-Region inference profile.
_GEO = {"us": "us", "eu": "eu", "ap": "apac", "ca": "ca"}
_TOOL = "lookup_code"
_HOOK = "veto_tool"
# A harness provisions a runtime and can take minutes to become ready or to finish deleting.
_HARNESS_WAIT_S = 600.0
# The deny reason is built from the hook payload, naming the tool use it was asked about, so
# the stream ties each denial to one tool request the model made.
_VETO = '''
def veto(event, context):
    ctx = event.get("context") or {}
    return {
        "decision": "deny",
        "reason": "|".join([str(event.get("event")), str(ctx.get("toolName")),
                            str(ctx.get("toolType")), str(ctx.get("toolUseId"))]),
    }
'''


def _room(ctx, cap: float, floor: float = 30.0) -> float:
    left = ctx.time_left()
    return max(floor, cap if left is None else min(cap, left - 120.0))


def _absent_ok(undo, *codes: str):
    """Cleanup treating only the named not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _drain_groups(logs, prefix: str, budget_s: float) -> None:
    """Delete every log group under ``prefix`` until three reads in a row find none."""
    end = time.monotonic() + budget_s
    empty = 0
    while empty < 3:
        pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
        found = [g["logGroupName"] for p in pages for g in p["logGroups"]]
        if found:
            empty = 0
            for name in found:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            empty += 1
        if empty < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log groups under {prefix!r} kept returning")
            time.sleep(2)


def _assume_doc(principal: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": principal},
                 "Action": "sts:AssumeRole"}
            ],
        }
    )


def _veto_function(ctx, iam, lam, logs) -> str:
    role = ctx.unique_name("sim2real-xsvc-veto-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_assume_doc("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_absent_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-xsvc-veto-")
    ctx.on_cleanup(lambda: _drain_groups(logs, f"/aws/lambda/{fn}", 120.0))
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("veto.py", _VETO)
    end = time.monotonic() + _room(ctx, 90.0)
    pause = 1.0
    while True:
        try:
            arn = lam.create_function(
                FunctionName=fn,
                Runtime="python3.13",
                Role=role_arn,
                Handler="veto.veto",
                Code={"ZipFile": zipped.getvalue()},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # Lambda refuses an execution role IAM has not propagated yet.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            if time.monotonic() > end:
                raise AssertionError(f"the veto function's role never became assumable: {err!r}")
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_absent_ok(lambda: lam.delete_function(FunctionName=fn),
                              "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    return arn


def _profile(ctx) -> str:
    return f"{_GEO[ctx.region.split('-')[0]]}.{_MODEL}"


def _runtime_policy(ctx, fn_arn: str, partition: str) -> str:
    base = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
                {
                    "Effect": "Allow",
                    "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                    "Resource": [
                        f"arn:{partition}:bedrock:*::foundation-model/{_MODEL}",
                        f"arn:{partition}:bedrock:{ctx.region}:{ctx.account}:inference-profile/"
                        f"{_profile(ctx)}",
                    ],
                },
                {
                    "Effect": "Allow",
                    "Action": ["ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken"],
                    "Resource": "*",
                },
                {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:DescribeLogStreams"],
                 "Resource": base},
                {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                 "Resource": f"{base}:log-stream:*"},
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


def _remove_harness(ctl, harness_id: str, budget_s: float) -> None:
    try:
        ctl.delete_harness(harnessId=harness_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = time.monotonic() + budget_s
    while True:
        try:
            state = ctl.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETE_FAILED" or time.monotonic() > end:
            raise AssertionError(f"teardown: harness still {state!r} after its delete")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A before_tool_call Lambda hook that denies skips the tool call: the hookEvent carries the
    function's deny, the call is never handed off, and the agent loop runs on to end_turn.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-lifecycle-hooks.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    runtime = ctx.client(
        "bedrock-agentcore", config=Config(read_timeout=240, retries={"max_attempts": 1})
    )
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    fn_arn = _veto_function(ctx, iam, lam, logs)
    exec_role = ctx.unique_name("sim2real-xsvc-vetoh-")
    exec_arn = iam.create_role(
        RoleName=exec_role,
        AssumeRolePolicyDocument=_assume_doc("bedrock-agentcore.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_absent_ok(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=exec_role, PolicyName="runtime",
                        PolicyDocument=_runtime_policy(ctx, fn_arn, partition))
    ctx.on_cleanup(_absent_ok(
        lambda: iam.delete_role_policy(RoleName=exec_role, PolicyName="runtime"), "NoSuchEntity"
    ))

    name = ("sim2real_veto_" + uuid.uuid4().hex[:12])[:40]
    ctx.on_cleanup(lambda: _drain_groups(logs, f"/aws/bedrock-agentcore/runtimes/harness_{name}-",
                                         120.0))
    tool = {
        "type": "inline_function",
        "name": _TOOL,
        "config": {
            "inlineFunction": {
                "description": "Look up the label stored for a code.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"code": {"type": "string", "description": "The code."}},
                    "required": ["code"],
                },
            }
        },
    }
    hooks = [
        {
            "beforeToolCall": {
                "name": _HOOK,
                "target": {"lambda": {"arn": fn_arn, "timeoutSeconds": 30,
                                      "failureMode": "allow"}},
            }
        }
    ]
    end = time.monotonic() + _room(ctx, 150.0)
    pause = 2.0
    while True:
        try:
            made = ctl.create_harness(
                harnessName=name,
                executionRoleArn=exec_arn,
                model={"bedrockModelConfig": {"modelId": _profile(ctx), "temperature": 0.0}},
                systemPrompt=[{"text": (
                    f"You must call the {_TOOL} tool exactly once for the code the user gives. "
                    "If that call is skipped or refused, do not call any tool again; reply with "
                    "the single word STOPPED."
                )}],
                tools=[tool],
                hooks=hooks,
                maxIterations=4,
                memory={"disabled": {}},
                tags={"sim2real": CHECK},
            )["harness"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # CreateHarness validates the new execution role, which IAM may not have propagated.
            if not err.get("Message", "").startswith("Role validation failed"):
                raise
            if time.monotonic() > end:
                raise AssertionError(f"the harness role never validated: {err!r}")
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
    harness_id = made["harnessId"]
    ctx.on_cleanup(lambda: _remove_harness(ctl, harness_id, budget_s=_HARNESS_WAIT_S))
    end = time.monotonic() + _room(ctx, _HARNESS_WAIT_S)
    while True:
        harness = ctl.get_harness(harnessId=harness_id)["harness"]
        if harness["status"] == "READY":
            break
        assert harness["status"] in ("CREATING", "UPDATING"), (
            f"harness reached {harness['status']!r}: {harness.get('failureReason')!r}"
        )
        if time.monotonic() > end:
            raise AssertionError(f"harness still {harness['status']!r} at the deadline")
        time.sleep(2)

    code = uuid.uuid4().hex[:8]
    out = runtime.invoke_harness(
        harnessArn=harness["arn"],
        runtimeSessionId=str(uuid.uuid4()),
        messages=[{"role": "user", "content": [{"text": f"Look up the code {code}."}]}],
    )
    events = list(out["stream"])
    kinds = [k for e in events for k in e]

    asked = []
    for e in events:
        block = (e.get("contentBlockStart") or {}).get("start") or {}
        if "toolUse" in block and block["toolUse"].get("name") == _TOOL:
            asked.append(block["toolUse"]["toolUseId"])
    stops = [e["messageStop"].get("stopReason") for e in events if "messageStop" in e]
    # Whether the model requests the tool is its own choice; without a request the hook has
    # nothing to decide, so that outcome is reported apart from any hook behaviour.
    assert asked, (
        f"the model made no {_TOOL} request, so the before_tool_call hook had no call to decide "
        f"(model outcome, not a hook result); stop reasons {stops!r}, event kinds {kinds!r}"
    )

    vetoes = [e["hookEvent"] for e in events
              if "hookEvent" in e and e["hookEvent"].get("name") == _HOOK]
    for veto in vetoes:
        got = (veto.get("type"), veto.get("decision"))
        assert got == ("before_tool_call", "deny"), (
            f"hookEvent carried {got!r}, expected ('before_tool_call', 'deny')"
        )
    want = sorted(f"before_tool_call|{_TOOL}|inline_function|{use}" for use in asked)
    reasons = sorted(str(veto.get("reason")) for veto in vetoes)
    matched = sum(1 for r in reasons if r in want)
    assert reasons == want, (
        f"{len(vetoes)} deny hookEvents for {len(asked)} tool requests, {matched} of them "
        "carrying the function's reason for one of those requests; each request gets exactly "
        "one denial built from its own payload"
    )
    # An inline function call is handed to the caller by ending the stream at a tool_use stop.
    assert stops and stops[-1] != "tool_use", (
        f"the stream ended at a tool_use stop, handing a denied call to the caller: {stops!r}"
    )
    assert "hook_stopped" not in stops, f"the denial stopped the invocation: {stops!r}"
    assert stops.count("tool_use") == stops.count("tool_result") == len(asked), (
        f"stop reasons {stops!r} do not pair each of the {len(asked)} denied tool requests "
        "with a skipped result fed back to the model"
    )
    assert stops[-1] == "end_turn", (
        f"the stream's messageStop reasons were {stops!r}; a denied tool call is skipped and the "
        "loop runs on to end_turn (max_iterations_exceeded means the model kept requesting the "
        "tool, a model outcome)"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
