"""harness-same-event-lambda-hooks-all-fire-and-any-deny-stops."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-same-event-lambda-hooks-all-fire-and-any-deny-stops"
GROUP = "harness-hooks"
SERVICES = ["bedrock-agentcore", "lambda"]

_MODEL = "amazon.nova-micro-v1:0"
_RUNTIME = "python3.13"

# One hook body, configured per function: it records that it ran as a tag on itself, optionally
# holds its answer back, then returns the configured decision with a reason naming itself.
_HOOK_SOURCE = '''
import os
import time

import boto3

_FN = getattr(boto3, "client")("lambda")


def handler(event, context):
    messages = (event.get("context") or {}).get("messages") or []
    words = []
    if messages and messages[-1].get("content"):
        words = str(messages[-1]["content"][0].get("text", "")).split()
    marker = words[-1] if words else "none"
    name = str(event.get("name"))
    _FN.tag_resource(Resource=context.invoked_function_arn, Tags={"fired-" + marker: name})
    time.sleep(float(os.environ.get("HOLD_S", "0")))
    decision = os.environ["DECISION"]
    if decision == "deny":
        return {"decision": "deny", "reason": "denied-by:" + name + ":" + marker}
    return {"decision": "allow"}
'''

# The second hook holds its answer, so the third denier answers before it.
_HOOKS = (("first_allows", "allow", "0"), ("second_denies_late", "deny", "6"),
          ("third_denies_early", "deny", "0"))


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Every Lambda hook on one harness event fires and reports its own decision, a slow denier
    included after a faster one has denied, and any deny stops the invocation with hook_stopped.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-lifecycle-hooks.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    runtime = ctx.client("bedrock-agentcore",
                         config=Config(read_timeout=180, retries={"max_attempts": 1}))

    fn_arns = _make_hook_functions(ctx, iam, awslambda, logs)
    harness_role = _make_harness_role(ctx, iam, list(fn_arns.values()))
    harness_name = ctx.unique_name("sim2real_hooks_").replace("-", "_")[:40]
    hooks = [{"beforeInvocation": {"name": name, "target": {"lambda": {
        "arn": fn_arns[name], "timeoutSeconds": 30, "failureMode": "allow"}}}}
        for name, _decision, _hold in _HOOKS]

    _wait_role_accepted(ctx, control, harness_name, harness_role, fn_arns[_HOOKS[0][0]])
    # fixed-wait: IAM propagation; the harness runtime re-validates its role after the create.
    time.sleep(15)
    ctx.on_cleanup(lambda p=f"/aws/bedrock-agentcore/runtimes/harness_{harness_name}-":
                   _reap_log_groups(logs, p))
    created = control.create_harness(
        harnessName=harness_name, executionRoleArn=harness_role,
        model={"bedrockModelConfig": {"modelId": _MODEL}}, hooks=hooks,
        tags={"sim2real": CHECK},
    )["harness"]
    harness_id = created["harnessId"]
    ctx.on_cleanup(lambda h=harness_id: _delete_harness(ctx, control, h))
    harness = _harness_ready(ctx, control, harness_id)

    marker = uuid.uuid4().hex[:10]
    out = runtime.invoke_harness(
        harnessArn=harness["arn"], runtimeSessionId=str(uuid.uuid4()),
        messages=[{"role": "user", "content": [{"text": f"check the request {marker}"}]}],
    )
    events = list(out["stream"])
    kinds = [k for e in events for k in e]

    reported = [e["hookEvent"] for e in events if "hookEvent" in e]
    by_name = {h.get("name"): (h.get("type"), h.get("decision"), h.get("reason"))
               for h in reported}
    expected = {
        name: ("before_invocation", decision,
               f"denied-by:{name}:{marker}" if decision == "deny" else None)
        for name, decision, _hold in _HOOKS
    }
    assert len(reported) == len(_HOOKS) and by_name == expected, (
        f"hookEvents {reported!r} do not report each configured hook once as {expected!r}"
    )
    stops = [e["messageStop"].get("stopReason") for e in events if "messageStop" in e]
    assert stops == ["hook_stopped"], f"stop reasons were {stops!r}; stream kinds {kinds!r}"
    deltas = [e for e in events if "contentBlockDelta" in e]
    assert deltas == [], f"the stopped invocation still streamed {len(deltas)} content deltas"

    # Independent read at each function: every hook was really invoked for this request.
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx, 60.0) - 60.0))
    while True:
        seen = {name: awslambda.list_tags(Resource=fn_arns[name])["Tags"].get(f"fired-{marker}")
                for name, _decision, _hold in _HOOKS}
        if all(seen[name] == name for name in seen) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert all(seen[name] == name for name in seen), (
        f"not every hook function recorded this invocation: {seen!r}"
    )


def _make_hook_functions(ctx, iam, awslambda, logs):
    """One function per configured hook under one role that may tag only these functions."""
    names = {hook: ctx.unique_name("sim2real-xsvc-hook-") for hook, _d, _h in _HOOKS}
    arns = {hook: f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
            for hook, fn in names.items()}
    role = ctx.unique_name("sim2real-xsvc-hookrole-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="self-tag", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": list(arns.values())}]}))
    ctx.on_cleanup(_teardown(
        lambda n=role: iam.delete_role_policy(RoleName=n, PolicyName="self-tag"), "NoSuchEntity"))

    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("hook.py", _HOOK_SOURCE)
    for hook, decision, hold in _HOOKS:
        fn = names[hook]
        ctx.on_cleanup(lambda g=f"/aws/lambda/{fn}": _reap_log_groups(logs, g))

        def attempt(fn=fn, decision=decision, hold=hold):
            try:
                return awslambda.create_function(
                    FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="hook.handler",
                    Code={"ZipFile": zipped.getvalue()}, Timeout=30,
                    Environment={"Variables": {"DECISION": decision, "HOLD_S": hold}},
                    Tags={"sim2real": CHECK})
            except ClientError as exc:
                # A new execution role is not assumable by Lambda at once; only that refusal waits.
                if exc.response["Error"]["Code"] == "InvalidParameterValueException" and (
                        "cannot be assumed" in str(exc)):
                    return None
                raise

        _retry(ctx, attempt, "the hook execution role to be assumable")
        ctx.on_cleanup(_teardown(lambda n=fn: awslambda.delete_function(FunctionName=n),
                                 "ResourceNotFoundException"))
    for fn in names.values():
        awslambda.get_waiter("function_active_v2").wait(
            FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arns


def _make_harness_role(ctx, iam, fn_arns):
    """The harness execution role: invoke the hook functions and run and log its runtime."""
    role = ctx.unique_name("sim2real-xsvc-hrnrole-")
    arn = iam.create_role(RoleName=role,
                          AssumeRolePolicyDocument=_trust("bedrock-agentcore.amazonaws.com"),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    groups = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"
    iam.put_role_policy(RoleName=role, PolicyName="harness", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arns},
            {"Effect": "Allow", "Resource": "*", "Action": [
                "ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken",
                "bedrock-agentcore:GetWorkloadAccessToken",
                "bedrock-agentcore:GetWorkloadAccessTokenForJWT"]},
            {"Effect": "Allow", "Resource": groups,
             "Action": ["logs:CreateLogGroup", "logs:DescribeLogStreams"]},
            {"Effect": "Allow", "Resource": f"{groups}:log-stream:*",
             "Action": ["logs:CreateLogStream", "logs:PutLogEvents"]},
        ]}))
    ctx.on_cleanup(_teardown(
        lambda n=role: iam.delete_role_policy(RoleName=n, PolicyName="harness"), "NoSuchEntity"))
    return arn


def _trust(service):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _wait_role_accepted(ctx, control, name, role_arn, fn_arn):
    """Retry a CreateHarness that is always refused after role validation (two hooks, one name)."""
    clash = [{"beforeInvocation": {"name": "same", "target": {"lambda": {"arn": fn_arn}}}},
             {"afterInvocation": {"name": "same", "target": {"lambda": {"arn": fn_arn}}}}]

    def attempt():
        try:
            made = control.create_harness(harnessName=name, executionRoleArn=role_arn,
                                          model={"bedrockModelConfig": {"modelId": _MODEL}},
                                          hooks=clash, tags={"sim2real": CHECK})
        except ClientError as exc:
            if exc.response["Error"]["Message"].startswith("Role validation failed"):
                return None
            return True
        _delete_harness(ctx, control, made["harness"]["harnessId"])
        raise AssertionError("CreateHarness accepted two hooks sharing one name")

    _retry(ctx, attempt, "CreateHarness to accept the new execution role")


def _harness_ready(ctx, control, harness_id):
    """Poll GetHarness until READY; a failed create raises with its reason."""
    deadline = time.monotonic() + max(30.0, min(600.0, _time_left(ctx, 600.0) - 120.0))
    while True:
        h = control.get_harness(harnessId=harness_id)["harness"]
        if h["status"] == "READY":
            return h
        if h["status"] in ("CREATE_FAILED", "UPDATE_FAILED"):
            raise AssertionError(f"harness settled at {h['status']}")
        if time.monotonic() > deadline:
            raise AssertionError(f"harness still {h['status']!r} when the wait ran out")
        time.sleep(2)


def _delete_harness(ctx, control, harness_id, *, budget_s=300.0):
    """Delete the harness and poll GetHarness until it reports not-found."""
    try:
        control.delete_harness(harnessId=harness_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = control.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"harness {harness_id} still present with status {status!r}")
        time.sleep(2)


def _retry(ctx, attempt, what, *, attempts=10):
    """Up to ``attempts`` tries of ``attempt`` with backoff, stopping early as time runs out."""
    pause = 2.0
    for _ in range(attempts):
        got = attempt()
        if got is not None:
            return got
        left = ctx.time_left()
        if left is not None and left < pause + 60.0:
            break
        time.sleep(pause)
        pause = min(pause * 1.7, 20.0)
    raise AssertionError(f"gave up waiting for {what} after {attempts} attempts")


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


def _reap_log_groups(logs, prefix: str, *, reads: int = 3, interval_s: float = 2.0,
                     budget_s: float = 60.0) -> None:
    """Delete every log group under ``prefix`` until ``reads`` consecutive reads find none."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups")
                 .paginate(logGroupNamePrefix=prefix) for g in page["logGroups"]]
        if found:
            absent = 0
            for name in found:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix} still present after {budget_s}s")
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
