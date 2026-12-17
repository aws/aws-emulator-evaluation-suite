"""harness-before-invocation-message-count-survives-context-truncation."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-before-invocation-message-count-survives-context-truncation"
GROUP = "harness-hooks"
SERVICES = ["bedrock-agentcore", "lambda"]

# The hook stops every invocation and reports, in its reason, what its context held.
_HOOK = '''
import json


def screen(event, context):
    ctx = event.get("context") or {}
    kept = ctx.get("messages") or []
    heads = []
    for message in kept:
        blocks = message.get("content") or [{}]
        heads.append(message.get("role", "") + ":" + (blocks[0].get("text") or "")[:11])
    return {
        "decision": "deny",
        "reason": json.dumps({
            "count": ctx.get("messageCount"),
            "kept": heads,
            "truncated": ctx.get("truncated", False),
        }, sort_keys=True),
    }
'''
_MODEL = "amazon.nova-micro-v1:0"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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


def _reap_prefix(logs, prefix: str, budget_s: float = 300.0) -> None:
    """Delete every log group under ``prefix`` until three reads in a row find none."""
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        names = [g["logGroupName"]
                 for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
                 for g in page["logGroups"]]
        quiet = 0 if names else quiet + 1
        for name in names:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if quiet < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix!r} kept coming back: {names!r}")
            time.sleep(2)


def _until(ctx, read, ok, what: str, wait_s: float, *, teardown: bool = False):
    """Read until ``ok`` accepts the value; raise with the last value once the time is spent.

    A teardown wait keeps its full bound: it runs after the body's time is spent.
    """
    left = None if teardown else ctx.time_left()
    stop = time.monotonic() + (wait_s if left is None else max(15.0, min(wait_s, left - 90.0)))
    value = read()
    while not ok(value):
        if time.monotonic() > stop:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _trusting(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _runtime_grants(ctx, hook_arn: str) -> str:
    """Invoke on the hook alone, plus what the harness runtime needs to start and write logs."""
    groups = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": hook_arn},
            {"Effect": "Allow", "Resource": "*",
             "Action": ["ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken",
                        "bedrock-agentcore:GetWorkloadAccessToken",
                        "bedrock-agentcore:GetWorkloadAccessTokenForJWT"]},
            {"Effect": "Allow", "Resource": groups,
             "Action": ["logs:CreateLogGroup", "logs:DescribeLogStreams"]},
            {"Effect": "Allow", "Resource": f"{groups}:log-stream:*",
             "Action": ["logs:CreateLogStream", "logs:PutLogEvents"]},
        ],
    })


def _harness_status(ctl, harness_id: str) -> str:
    try:
        return ctl.get_harness(harnessId=harness_id)["harness"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _screened(rt, harness_arn: str, messages: list) -> list:
    """Invoke the harness once and return every event of its response stream."""
    out = rt.invoke_harness(harnessArn=harness_arn, runtimeSessionId=str(uuid.uuid4()),
                            messages=messages)
    return list(out["stream"])


def _hook_report(events: list, hook: str) -> dict:
    """The decision and parsed reason of the single hookEvent the named hook produced."""
    mine = [e["hookEvent"] for e in events if e.get("hookEvent", {}).get("name") == hook]
    assert len(mine) == 1, f"expected one hookEvent from {hook!r}; stream was {[list(e) for e in events]!r}"
    assert (mine[0].get("type"), mine[0].get("decision")) == ("before_invocation", "deny"), (
        f"the hook event was {mine[0]!r}"
    )
    return json.loads(mine[0].get("reason") or "{}")


def _text(role: str, text: str) -> dict:
    return {"role": role, "content": [{"text": text}]}


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A before_invocation Lambda hook's messageCount counts every message of the InvokeHarness
    request even when a context over 64 KiB keeps only the newest message and is marked truncated.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-lifecycle-hooks.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    rt = ctx.client("bedrock-agentcore", config=Config(read_timeout=180, retries={"max_attempts": 1}))

    hook_role = ctx.unique_name("sim2real-xsvc-mcount-fn-")[:64]
    runtime_role = ctx.unique_name("sim2real-xsvc-mcount-rt-")[:64]
    fn = ctx.unique_name("sim2real-xsvc-mcount-")[:64]
    harness_name = ctx.unique_name("sim2real_mcount_").replace("-", "_")[:40]
    hook = "count_messages"

    runtime_role_arn = iam.create_role(RoleName=runtime_role,
                                       AssumeRolePolicyDocument=_trusting("bedrock-agentcore.amazonaws.com"),
                                       Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=runtime_role), "NoSuchEntity"))
    hook_role_arn = iam.create_role(RoleName=hook_role,
                                    AssumeRolePolicyDocument=_trusting("lambda.amazonaws.com"),
                                    Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=hook_role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("screen.py", _HOOK)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=hook_role_arn, Handler="screen.screen",
                Code={"ZipFile": archive.getvalue()}, Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(min(2 ** attempt, 10))
    assert fn_arn, "CreateFunction kept refusing the new execution role"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    state = _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
                   lambda s: s in ("Active", "Failed"), "hook function state", wait_s=120.0)
    assert state == "Active", f"the hook function settled {state!r}, expected 'Active'"

    iam.put_role_policy(RoleName=runtime_role, PolicyName="runtime",
                        PolicyDocument=_runtime_grants(ctx, fn_arn))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=runtime_role, PolicyName="runtime"),
                             "NoSuchEntity"))

    # The harness runtime writes log groups of its own that outlive DeleteHarness.
    ctx.on_cleanup(lambda: _reap_prefix(logs, f"/aws/bedrock-agentcore/runtimes/harness_{harness_name}-"))
    hooks = [{"beforeInvocation": {"name": hook, "target": {
        "lambda": {"arn": fn_arn, "timeoutSeconds": 30, "failureMode": "allow"}}}}]
    harness = None
    for attempt in range(10):
        try:
            harness = ctl.create_harness(harnessName=harness_name, executionRoleArn=runtime_role_arn,
                                         model={"bedrockModelConfig": {"modelId": _MODEL}},
                                         hooks=hooks, tags={"sim2real": CHECK})["harness"]
            break
        except ClientError as exc:
            # A new role fails the harness's role check until IAM has propagated it.
            if not exc.response["Error"]["Message"].startswith("Role validation failed"):
                raise
            time.sleep(min(2 ** attempt, 20))
    assert harness, "CreateHarness kept failing role validation for the new role"
    harness_id = harness["harnessId"]

    def drop_harness() -> None:
        try:
            ctl.delete_harness(harnessId=harness_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        final = _until(ctx, lambda: _harness_status(ctl, harness_id),
                       lambda s: s in ("GONE", "DELETE_FAILED"), "harness delete", wait_s=600.0,
                       teardown=True)
        if final != "GONE":
            raise AssertionError(f"harness delete ended {final!r}")

    ctx.on_cleanup(drop_harness)
    status = _until(ctx, lambda: _harness_status(ctl, harness_id),
                    lambda s: s in ("READY", "CREATE_FAILED"), "harness status", wait_s=600.0)
    assert status == "READY", f"the harness settled {status!r}, expected 'READY'"
    arn = ctl.get_harness(harnessId=harness_id)["harness"]["arn"]

    tag = uuid.uuid4().hex[:6]
    short = [_text("user", f"alpha{tag} hi"), _text("assistant", f"bravo{tag} ok"),
             _text("user", f"charl{tag} go")]
    small = _hook_report(_screened(rt, arn, short), hook)
    assert small == {"count": 3, "kept": [f"user:alpha{tag}", f"assistant:bravo{tag}",
                                           f"user:charl{tag}"], "truncated": False}, (
        f"a three-message request reached the hook as {small!r}"
    )

    # Each message alone fits in 64 KiB, any two together do not.
    pad = "z" * 40_000
    long = [_text("user", f"delta{tag} " + pad), _text("assistant", f"echo0{tag} " + pad),
            _text("user", f"foxtr{tag} " + pad)]
    large = _hook_report(_screened(rt, arn, long), hook)
    assert large == {"count": 3, "kept": [f"user:foxtr{tag}"], "truncated": True}, (
        f"a three-message request over 64 KiB reached the hook as {large!r}; expected messageCount 3, "
        f"only the newest message kept and truncated true"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
