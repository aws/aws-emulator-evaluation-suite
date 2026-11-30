"""harness-lambda-hook-events-report-applied-decisions."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-lambda-hook-events-report-applied-decisions"
GROUP = "harness-hooks"
SERVICES = ["bedrock-agentcore", "lambda"]

_MODEL = "amazon.nova-micro-v1:0"

# One function serves four hooks, told apart by the hook name in the payload. A prompt that
# starts with "hold " makes strict_unreadable answer invalidly and hard_stop allow.
_DECIDER_SOURCE = """
def decide(event, context):
    name = event.get("name")
    if name == "plain_allow":
        return {"decision": "allow"}
    if name == "unreadable":
        return {"decision": "perhaps"}
    blocks = ((event.get("context") or {}).get("messages") or [{}])[-1].get("content") or [{}]
    text = blocks[0].get("text", "")
    held = text.startswith("hold ")
    if name == "strict_unreadable":
        return {"decision": "perhaps"} if held else {"decision": "allow"}
    if held:
        return {"decision": "allow"}
    return {"decision": "deny", "reason": "blocked:" + text[::-1]}
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_groups(logs, prefix: str, budget_s: float = 120.0) -> None:
    """Delete every log group under ``prefix`` until three reads in a row find none."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
        names = [g["logGroupName"] for p in pages for g in p["logGroups"]]
        if names:
            clean = 0
            for name in names:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix!r} kept returning")
            time.sleep(2)


def _service_trust(principal: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _runtime_grants(ctx, fn_arn: str) -> str:
    """Invoke on the hook function, plus what the harness runtime needs to start and log."""
    groups = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"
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
                    "Resource": groups,
                },
                {
                    "Effect": "Allow",
                    "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                    "Resource": f"{groups}:log-stream:*",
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


def _remove_harness(ctl, harness_id: str, budget_s: float = 600.0) -> None:
    try:
        ctl.delete_harness(harnessId=harness_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = ctl.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"harness delete ended at {status!r}")
        time.sleep(2)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each Lambda hook's hookEvent carries the decision the harness applied: allow with no reason,
    the failureMode decision (allow, then deny) for one invalid answer, and the function's deny.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-lifecycle-hooks.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    rt = ctx.client(
        "bedrock-agentcore", config=Config(read_timeout=180, retries={"max_attempts": 1})
    )

    fn_role = ctx.unique_name("sim2real-xsvc-adfn-")[:64]
    run_role = ctx.unique_name("sim2real-xsvc-adrt-")[:64]
    fn = ctx.unique_name("sim2real-xsvc-addecide-")[:64]
    harness_name = ("sim2real_ad_" + uuid.uuid4().hex)[:40]

    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=_service_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    run_role_arn = iam.create_role(
        RoleName=run_role,
        AssumeRolePolicyDocument=_service_trust("bedrock-agentcore.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=run_role), "NoSuchEntity"))

    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("decider.py", _DECIDER_SOURCE)
    ctx.on_cleanup(lambda: _purge_groups(logs, f"/aws/lambda/{fn}"))
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn,
                Runtime="python3.13",
                Role=fn_role_arn,
                Handler="decider.decide",
                Code={"ZipFile": blob.getvalue()},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            if _time_left(ctx) < 120:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert fn_arn, "the hook function's role never became assumable"
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    iam.put_role_policy(
        RoleName=run_role, PolicyName="runtime", PolicyDocument=_runtime_grants(ctx, fn_arn)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=run_role, PolicyName="runtime"),
            "NoSuchEntity",
        )
    )

    def _hook(name: str, failure_mode: str) -> dict:
        target = {"lambda": {"arn": fn_arn, "timeoutSeconds": 30, "failureMode": failure_mode}}
        return {"beforeInvocation": {"name": name, "target": target}}

    hooks = [
        _hook("plain_allow", "deny"),
        _hook("unreadable", "allow"),
        _hook("strict_unreadable", "deny"),
        _hook("hard_stop", "allow"),
    ]
    # fixed-wait: IAM propagation; the runtime re-checks the role after CreateHarness returns.
    time.sleep(15)
    ctx.on_cleanup(
        lambda: _purge_groups(logs, f"/aws/bedrock-agentcore/runtimes/harness_{harness_name}-")
    )
    created = None
    for attempt in range(10):
        try:
            created = ctl.create_harness(
                harnessName=harness_name,
                executionRoleArn=run_role_arn,
                model={"bedrockModelConfig": {"modelId": _MODEL}},
                hooks=hooks,
                tags={"sim2real": CHECK},
            )["harness"]
            break
        except ClientError as exc:
            if not exc.response["Error"]["Message"].startswith("Role validation failed"):
                raise
            if _time_left(ctx) < 300:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert created, "CreateHarness kept refusing the new execution role"
    harness_id = created["harnessId"]
    assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,39}-[a-zA-Z0-9]{10}", harness_id), (
        f"CreateHarness returned a harnessId of length {len(harness_id)} off its documented pattern"
    )
    ctx.on_cleanup(lambda: _remove_harness(ctl, harness_id))

    deadline = time.monotonic() + max(30.0, min(600.0, _time_left(ctx) - 240.0))
    harness = ctl.get_harness(harnessId=harness_id)["harness"]
    while harness["status"] not in ("READY", "CREATE_FAILED"):
        assert time.monotonic() < deadline, f"harness still {harness['status']!r}"
        time.sleep(2)
        harness = ctl.get_harness(harnessId=harness_id)["harness"]
    assert harness["status"] == "READY", (
        f"harness settled at {harness['status']!r}: {harness.get('failureReason')!r}"
    )

    def _invoke(prompt: str) -> tuple[dict, list]:
        events = list(
            rt.invoke_harness(
                harnessArn=harness["arn"],
                runtimeSessionId=str(uuid.uuid4()),
                messages=[{"role": "user", "content": [{"text": prompt}]}],
            )["stream"]
        )
        by_name = {}
        for event in events:
            if "hookEvent" in event:
                by_name.setdefault(event["hookEvent"].get("name"), []).append(event["hookEvent"])
        kinds = [k for e in events for k in e]
        assert sorted(by_name) == ["hard_stop", "plain_allow", "strict_unreadable", "unreadable"], (
            f"hookEvents named {sorted(by_name)!r}; stream event kinds were {kinds!r}"
        )
        assert all(len(v) == 1 for v in by_name.values()), f"repeated hookEvents: {by_name!r}"
        for name, (event,) in by_name.items():
            assert event.get("type") == "before_invocation", f"{name} reported {event!r}"
        stops = [e["messageStop"].get("stopReason") for e in events if "messageStop" in e]
        return {n: v[0] for n, v in by_name.items()}, stops

    # A valid allow from the failureMode deny hook; only hard_stop denies.
    prompt = f"check order {uuid.uuid4().hex[:10]}"
    first, stops = _invoke(prompt)
    plain = first["plain_allow"]
    assert plain.get("decision") == "allow", f"plain_allow reported {plain!r}"
    assert "reason" not in plain, f"an allow returned without a reason reported one: {plain!r}"
    strict = first["strict_unreadable"]
    assert strict.get("decision") == "allow", f"a valid allow under failureMode deny: {strict!r}"
    unreadable = first["unreadable"]
    assert unreadable.get("decision") == "allow", (
        f"an invalid answer under failureMode allow reported {unreadable!r}"
    )
    stop = first["hard_stop"]
    assert stop.get("decision") == "deny", f"hard_stop reported {stop!r}"
    assert stop.get("reason") == f"blocked:{prompt[::-1]}", f"hard_stop reported {stop!r}"
    assert stops == ["hook_stopped"], f"messageStop reasons were {stops!r}"

    # The same invalid answer from two hooks differing only in failureMode; hard_stop allows.
    second, stops = _invoke(f"hold order {uuid.uuid4().hex[:10]}")
    assert second["unreadable"].get("decision") == "allow", (
        f"an invalid answer under failureMode allow reported {second['unreadable']!r}"
    )
    assert second["strict_unreadable"].get("decision") == "deny", (
        f"an invalid answer under failureMode deny reported {second['strict_unreadable']!r}"
    )
    for name in ("plain_allow", "hard_stop"):
        assert second[name].get("decision") == "allow", f"{name} reported {second[name]!r}"
    assert stops == ["hook_stopped"], f"messageStop reasons with only a failureMode deny: {stops!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
