"""concurrent-add-permission-distinct-principals."""
from __future__ import annotations

import io
import json
import textwrap
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "concurrent-add-permission-distinct-principals"
GROUP = "permissions"
SERVICES = ["iam", "lambda"]

_BASIC_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_ROLE_NOT_READY = ("InvalidParameterValueException",
                    "The role defined for the function cannot be assumed by Lambda.")
_CONCURRENT_UPDATE = ("ResourceConflictException",
                      "The function could not be updated due to a concurrent update operation.")

# Sixteen distinct AWS service principals; none needs a SourceArn to be granted invoke access.
# Eight parallel callers send them, so calls overlap without exceeding the caller cap.
_CALLERS = 8
_PRINCIPALS = [
    "s3.amazonaws.com",
    "sns.amazonaws.com",
    "events.amazonaws.com",
    "logs.amazonaws.com",
    "apigateway.amazonaws.com",
    "elasticloadbalancing.amazonaws.com",
    "states.amazonaws.com",
    "dynamodb.amazonaws.com",
    "kinesis.amazonaws.com",
    "firehose.amazonaws.com",
    "scheduler.amazonaws.com",
    "ssm.amazonaws.com",
    "config.amazonaws.com",
    "iot.amazonaws.com",
    "cognito-idp.amazonaws.com",
    "backup.amazonaws.com",
]


def _function_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", textwrap.dedent("def handler(event, context):\n    return event\n"))
    return buf.getvalue()


def _execution_role(ctx) -> str:
    """Create a fresh Lambda execution role trusted by lambda.amazonaws.com and return its ARN."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-role")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC_POLICY)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC_POLICY))
    return role["Arn"]


def _create_function(lam, *, deadline_s: float, **kwargs):
    """CreateFunction, retried while a just-created execution role has not yet propagated."""
    deadline = time.monotonic() + deadline_s
    while True:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            pair = (err.get("Code"), err.get("Message"))
            if pair != _ROLE_NOT_READY or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _wait_active(lam, name: str, *, timeout_s: float = 60.0) -> None:
    deadline = time.monotonic() + timeout_s
    state = None
    while time.monotonic() < deadline:
        cfg = lam.get_function_configuration(FunctionName=name)
        state = cfg["State"]
        if state == "Active":
            return
        if state == "Failed":
            raise AssertionError(f"function {name} entered Failed: {cfg.get('StateReasonCode')}")
        time.sleep(1.0)
    raise AssertionError(f"function {name} did not reach Active within {timeout_s}s, last state {state!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """16 AddPermission calls from 8 parallel callers, distinct StatementIds/Principals, each land
    exactly once with their own Principal and Action, and the policy RevisionId advances.
    """
    lam = ctx.client("lambda")
    role_arn = _execution_role(ctx)
    fn = ctx.unique_name("sim2real-behav-fn")
    _create_function(
        lam,
        deadline_s=90,
        FunctionName=fn,
        Runtime="python3.12",
        Handler="index.handler",
        Role=role_arn,
        Code={"ZipFile": _function_zip()},
        MemorySize=128,
        Timeout=10,
    )
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=fn))
    _wait_active(lam, fn)

    baseline_sid = ctx.unique_name("sim2real-baseline")
    lam.add_permission(
        FunctionName=fn,
        StatementId=baseline_sid,
        Action="lambda:InvokeFunction",
        Principal="cloudformation.amazonaws.com",
    )
    rev_before = lam.get_policy(FunctionName=fn)["RevisionId"]

    base_sid = ctx.unique_name("sim2real-grant")
    sids = [f"{base_sid}-{i:02d}" for i in range(len(_PRINCIPALS))]

    def _grant(sid: str, principal: str, *, deadline_s: float = 60.0):
        """AddPermission, retried on AWS serializing this call behind a sibling's write."""
        deadline = time.monotonic() + deadline_s
        while True:
            try:
                return lam.add_permission(
                    FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction", Principal=principal,
                )
            except ClientError as exc:
                err = exc.response.get("Error", {})
                pair = (err.get("Code"), err.get("Message"))
                if pair != _CONCURRENT_UPDATE or time.monotonic() > deadline:
                    raise
                time.sleep(1)

    with ThreadPoolExecutor(max_workers=_CALLERS) as pool:
        futures = {
            pool.submit(_grant, sid, principal): (sid, principal)
            for sid, principal in zip(sids, _PRINCIPALS)
        }
        results = {}
        for fut in as_completed(futures, timeout=90):
            sid, principal = futures[fut]
            results[sid] = (principal, fut.result())

    assert len(results) == len(_PRINCIPALS), (
        f"expected all {len(_PRINCIPALS)} parallel AddPermission calls to land, "
        f"got {len(results)}: {sorted(results)}"
    )

    policy_after = lam.get_policy(FunctionName=fn)
    rev_after = policy_after["RevisionId"]
    statements = {s["Sid"]: s for s in json.loads(policy_after["Policy"])["Statement"]}

    assert len(statements) == len(_PRINCIPALS) + 1, (
        f"expected {len(_PRINCIPALS) + 1} statements (16 grants + the baseline), "
        f"got {len(statements)}: {sorted(statements)}"
    )
    assert baseline_sid in statements, f"the baseline statement {baseline_sid!r} must survive the burst"

    for sid, principal in zip(sids, _PRINCIPALS):
        assert sid in statements, f"statement {sid!r} is missing from the policy: {sorted(statements)}"
        stmt = statements[sid]
        assert stmt["Effect"] == "Allow", f"{sid}: expected Effect 'Allow', got {stmt.get('Effect')!r}"
        assert stmt["Action"] == "lambda:InvokeFunction", (
            f"{sid}: expected Action 'lambda:InvokeFunction', got {stmt.get('Action')!r}"
        )
        assert stmt["Principal"] == {"Service": principal}, (
            f"{sid}: expected Principal {{'Service': {principal!r}}}, got {stmt.get('Principal')!r}"
        )
        assert stmt["Resource"].endswith(f":function:{fn}"), (
            f"{sid}: expected Resource to name function {fn!r}, got {stmt.get('Resource')!r}"
        )

    assert rev_after != rev_before, (
        f"RevisionId must advance after the concurrent burst; stayed at {rev_before!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
