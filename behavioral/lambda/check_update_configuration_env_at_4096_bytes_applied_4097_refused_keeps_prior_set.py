"""update-configuration-env-at-4096-bytes-applied-4097-refused-keeps-prior-set."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-env-at-4096-bytes-applied-4097-refused-keeps-prior-set"
GROUP = "function_config"
SERVICES = ["lambda"]

_ENV_CAP = 4096
_KEYS = 12

_GUEST = """\
import os


def handler(event, context):
    return {name: os.environ[name] for name in os.environ if name.startswith("ENVCAP_")}
"""


def _sized_env(total: int, tag: str) -> dict[str, str]:
    """Twelve variables whose compact JSON object is ``total`` bytes, the last one padded."""
    env = {f"ENVCAP_{i:02d}": f"{tag}{i}" for i in range(_KEYS)}
    env["ENVCAP_PAD"] = ""
    used = len(json.dumps(env, separators=(",", ":")).encode())
    env["ENVCAP_PAD"] = "z" * (total - used)
    size = len(json.dumps(env, separators=(",", ":")).encode())
    assert size == total, f"built an environment of {size} bytes, wanted {total}"
    return env


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _GUEST)
    return out.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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


def _exec_role(ctx, fn_name: str) -> str:
    """A role Lambda can assume, allowed to write only to this function's existing log group.

    Without logs:CreateLogGroup a log flush landing after teardown cannot recreate the group.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-envcap-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}"
    logs_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": [group, f"{group}:*"]}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(logs_policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"), "NoSuchEntity"))
    return arn


def _create_when_role_visible(lam, **kwargs) -> dict:
    """CreateFunction, retried while a new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _guest_view(lam, fn: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the handler failed: {body!r}"
    return body


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionConfiguration applies an environment of exactly 4096 bytes, refuses 4097 with
    InvalidParameterValueException quoting the measured size, and the 4096-byte set keeps serving.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-envcap-")
    role = _exec_role(ctx, fn)
    group = f"/aws/lambda/{fn}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    _create_when_role_visible(
        lam, FunctionName=fn, Runtime="python3.13", Role=role, Handler="main.handler",
        Code={"ZipFile": _package()}, Timeout=15, MemorySize=128,
        Environment={"Variables": {"ENVCAP_00": "seed"}}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    assert _guest_view(lam, fn) == {"ENVCAP_00": "seed"}, "the seed environment did not reach the guest"

    at_cap = _sized_env(_ENV_CAP, "in")
    lam.update_function_configuration(FunctionName=fn, Environment={"Variables": at_cap})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stored = lam.get_function_configuration(FunctionName=fn)
    assert stored["Environment"]["Variables"] == at_cap, (
        f"a 4096-byte environment must be stored whole; stored keys {sorted(stored['Environment']['Variables'])!r}"
    )
    assert stored["LastUpdateStatus"] == "Successful", (
        f"the 4096-byte update ended {stored['LastUpdateStatus']!r}"
    )
    seen = _guest_view(lam, fn)
    assert seen == at_cap, f"the guest saw {len(seen)} variables, not the 4096-byte set of {len(at_cap)}"

    over_cap = _sized_env(_ENV_CAP + 1, "ex")
    code, msg = _refusal(lambda: lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": over_cap}))
    assert code == "InvalidParameterValueException", f"4097 bytes must be refused; got {code!r} {msg!r}"
    assert msg == (
        "Lambda was unable to configure your environment variables because the environment "
        f"variables you have provided exceeded the 4KB limit. Measured size: {_ENV_CAP + 1} bytes"
    ), f"the refusal must quote the measured size; got {msg!r}"

    after = lam.get_function_configuration(FunctionName=fn)
    assert after["Environment"]["Variables"] == at_cap, (
        "the refused update must leave the 4096-byte set in place; stored keys "
        f"{sorted(after['Environment']['Variables'])!r}"
    )
    assert after["RevisionId"] == stored["RevisionId"], (
        f"the refused update moved the revision from {stored['RevisionId']!r} to {after['RevisionId']!r}"
    )
    assert _guest_view(lam, fn) == at_cap, "after the refusal the guest no longer sees the 4096-byte set"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
