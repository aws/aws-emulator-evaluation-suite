"""harness-duplicate-lambda-hook-names-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-duplicate-lambda-hook-names-rejected"
GROUP = "harness-hooks"
SERVICES = ["bedrock-agentcore-control", "lambda"]

_ALLOW_ALL = "def decide(event, context):\n    return {'decision': 'allow'}\n"
_MODEL_ID = "amazon.nova-micro-v1:0"


def _assume_doc(principal: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": principal},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )


def _runtime_grants(region: str, account: str, fn_arn: str) -> str:
    """Invoke on the hook function, plus the runtime's image, log and identity needs."""
    group = f"arn:aws:logs:{region}:{account}:log-group:/aws/bedrock-agentcore/runtimes/*"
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
                    "Resource": group,
                },
                {
                    "Effect": "Allow",
                    "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                    "Resource": f"{group}:log-stream:*",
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


def _tolerate(undo, *codes: str):
    """Cleanup step; every failure but the resource's own not-found codes propagates."""

    def step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return step


def _sweep_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Keep deleting ``name`` until three reads in a row miss it; raise past the budget."""
    cutoff = time.monotonic() + budget_s
    run_len = 0
    while run_len < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            run_len = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            run_len += 1
        if run_len < 3:
            if time.monotonic() > cutoff:
                raise AssertionError(f"log group {name!r} would not stay deleted")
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


def _bundle() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as zf:
        zf.writestr("decide.py", _ALLOW_ALL)
    return data.getvalue()


def _hook_function(lam, name: str, role_arn: str) -> str:
    for j in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="decide.decide",
                Code={"ZipFile": _bundle()},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** j, 10))
    raise AssertionError("Lambda would not accept the new role")


def _hooks(fn_arn: str, first: str, second: str) -> list:
    target = {"lambda": {"arn": fn_arn, "timeoutSeconds": 10}}
    return [
        {"beforeInvocation": {"name": first, "target": target}},
        {"afterInvocation": {"name": second, "target": target}},
    ]


def _listed_names(ctl) -> set:
    names = set()
    token = None
    while True:
        page = ctl.list_harnesses(**({"nextToken": token} if token else {}))
        names.update(h.get("harnessName") for h in page["harnesses"])
        token = page.get("nextToken")
        if not token:
            return names


def _rejection(ctl, fn):
    """``(code, message)`` of the refusal; an accepted create is deleted and then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctl.delete_harness(harnessId=result["harness"]["harnessId"])
    raise AssertionError("CreateHarness accepted duplicate hook names; the harness was deleted")


def _await_ready(ctl, hid: str, budget_s: float = 600.0) -> dict:
    stop = time.monotonic() + budget_s
    while True:
        h = ctl.get_harness(harnessId=hid)["harness"]
        if h["status"] == "READY":
            return h
        if h["status"] == "CREATE_FAILED":
            raise AssertionError(f"control harness failed: {h.get('failureReason')!r}")
        if time.monotonic() > stop:
            raise AssertionError(f"control harness still {h['status']!r} after {budget_s}s")
        time.sleep(2)


def _drop_harness(ctl, hid: str, budget_s: float = 600.0) -> None:
    """DeleteHarness, then poll until it is not found."""
    try:
        ctl.delete_harness(harnessId=hid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            status = ctl.get_harness(harnessId=hid)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETE_FAILED" or time.monotonic() > stop:
            raise AssertionError(f"harness delete ended at {status!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateHarness with two Lambda hooks sharing one name is refused and no harness appears,
    while the same request with distinct hook names creates a harness reporting both hooks.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-lifecycle-hooks.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")

    fn_role = ctx.unique_name("sim2real-xsvc-hkdup-fnrole-")
    rt_role = ctx.unique_name("sim2real-xsvc-hkdup-role-")
    fn = ctx.unique_name("sim2real-xsvc-hkdup-fn-")
    harness_name = ctx.unique_name("sim2real_hkdup_").replace("-", "_")[:40]

    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=_assume_doc("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _sweep_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _hook_function(lam, fn, fn_role_arn)
    ctx.on_cleanup(_tolerate(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))

    rt_role_arn = iam.create_role(
        RoleName=rt_role,
        AssumeRolePolicyDocument=_assume_doc("bedrock-agentcore.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role(RoleName=rt_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=rt_role,
        PolicyName="runtime",
        PolicyDocument=_runtime_grants(ctx.region, ctx.account, fn_arn),
    )
    ctx.on_cleanup(
        _tolerate(lambda: iam.delete_role_policy(RoleName=rt_role, PolicyName="runtime"), "NoSuchEntity")
    )

    def create(hooks):
        return lambda: ctl.create_harness(
            harnessName=harness_name,
            executionRoleArn=rt_role_arn,
            model={"bedrockModelConfig": {"modelId": _MODEL_ID}},
            hooks=hooks,
            tags={"sim2real": CHECK},
        )

    # A new execution role is refused until IAM propagates it; wait that out, then grade.
    for j in range(8):
        got = _rejection(ctl, create(_hooks(fn_arn, "gate", "gate")))
        if not got[1].startswith("Role validation failed"):
            break
        time.sleep(min(2 ** j, 15))
    want = ("ValidationException", "Lifecycle hook names must be unique within a harness: gate")
    assert got == want, f"duplicate hook names were refused with {got!r}"
    assert harness_name not in _listed_names(ctl), "the refused CreateHarness still left a harness"

    # fixed-wait: IAM propagation; the runtime re-validates the role after CreateHarness returns.
    time.sleep(15)
    # The harness runtime writes its own log group, which DeleteHarness leaves behind.
    runtime_logs = f"/aws/bedrock-agentcore/runtimes/harness_{harness_name}-"
    ctx.on_cleanup(lambda: _reap_runtime_logs(logs, runtime_logs))
    created = create(_hooks(fn_arn, "gate_in", "gate_out"))()["harness"]
    hid = created["harnessId"]
    ctx.on_cleanup(lambda: _drop_harness(ctl, hid))
    ready = _await_ready(ctl, hid)
    names = sorted(
        next(iter(h.values()))["name"] for h in ready.get("hooks") or []
    )
    assert names == ["gate_in", "gate_out"], f"the control harness reports hook names {names!r}"
    assert harness_name in _listed_names(ctl), "ListHarnesses does not show the control harness"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
