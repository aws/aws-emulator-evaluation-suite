"""python-putenv-bypasses-environ-and-reserved-key-override-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python-putenv-bypasses-environ-and-reserved-key-override-rejected"
GROUP = "python-runtime"
SERVICES = ["lambda"]

# os.putenv changes the process environment a child inherits, but not the os.environ mapping.
_SOURCE = '''\
import os
import subprocess
import sys


def handler(event, context):
    os.putenv("SCRATCH_PUT", "x")
    child = subprocess.run(
        [sys.executable, "-c", "import os; print(os.environ.get('SCRATCH_PUT'))"],
        capture_output=True, text=True, timeout=20,
    )
    keys = list(os.environ)
    return {
        "count": len(keys),
        "keys": sorted(keys),
        "function_name": dict(os.environ.items()).get("AWS_LAMBDA_FUNCTION_NAME"),
        "execution_env": os.environ.get("AWS_EXECUTION_ENV"),
        "configured": os.environ.get("CONFIGURED_VAR"),
        "put": os.environ.get("SCRATCH_PUT"),
        "child": child.stdout.strip(),
    }
'''
_RUNTIMES = ("python3.12", "python3.13")
_DOCUMENTED = {
    "_HANDLER", "AWS_REGION", "AWS_EXECUTION_ENV", "AWS_LAMBDA_FUNCTION_NAME",
    "AWS_LAMBDA_FUNCTION_MEMORY_SIZE", "AWS_LAMBDA_FUNCTION_VERSION", "LAMBDA_TASK_ROOT",
}
_REFUSAL = (
    "Lambda was unable to configure your environment variables because the environment "
    "variables you have provided contains reserved keys that are currently not supported for "
    "modification. Reserved keys used in this request: AWS_LAMBDA_FUNCTION_NAME"
)

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; any error but the named not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` reads in a row find it gone."""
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
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _drop_function(ctx, lam, name: str) -> None:
    """Delete the function and wait until GetFunction answers not found."""
    lam.delete_function(FunctionName=name)
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 900.0) - 30))
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} could still be read after DeleteFunction")


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pyenv-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", f"CreateRole gave ARN {arn!r}"
    return arn


def _make_function(ctx, lam, logs, role: str, runtime: str) -> str:
    name = ctx.unique_name("sim2real-pyenv-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime=runtime, Handler="app.handler", Role=role,
                Code={"ZipFile": _bundle()}, Timeout=30, MemorySize=256,
                Environment={"Variables": {"CONFIGURED_VAR": "first"}},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # Until IAM propagates the new role, Lambda reports it cannot assume it.
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err["Message"] or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=name: _drop_function(ctx, lam, n),
                             "ResourceNotFoundException"))
    arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
    assert made["FunctionArn"] == arn, f"CreateFunction gave ARN {made['FunctionArn']!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _call(lam, name: str, runtime: str) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    out = json.loads(resp["Payload"].read())
    assert (resp["StatusCode"], resp.get("FunctionError")) == (200, None), (
        f"{runtime}: invoke answered {resp['StatusCode']!r}, error {resp.get('FunctionError')!r}; "
        f"payload {out!r}"
    )
    return out


def _reconfigure(lam, name: str, variables: dict) -> None:
    lam.update_function_configuration(FunctionName=name, Environment={"Variables": variables})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """On python3.12 and python3.13 os.putenv reaches a child process but not os.environ, which holds
    the runtime's reserved keys; a configuration override of AWS_LAMBDA_FUNCTION_NAME is refused.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _make_role(ctx)

    for runtime in _RUNTIMES:
        fn = _make_function(ctx, lam, logs, role, runtime)
        out = _call(lam, fn, runtime)
        keys = out.get("keys")
        assert isinstance(keys, list) and out.get("count") == len(keys) > 0, (
            f"{runtime}: environ reported count {out.get('count')!r} for keys {keys!r}"
        )
        missing = sorted((_DOCUMENTED | {"CONFIGURED_VAR"}) - set(keys))
        assert missing == [] and "SCRATCH_PUT" not in keys, (
            f"{runtime}: os.environ lacks {missing!r} or holds SCRATCH_PUT; keys {keys!r}"
        )
        seen = {k: out.get(k) for k in ("function_name", "execution_env", "configured", "put",
                                        "child")}
        want = {"function_name": fn, "execution_env": f"AWS_Lambda_{runtime}",
                "configured": "first", "put": None, "child": "x"}
        assert seen == want, f"{runtime}: handler reported {seen!r}, expected {want!r}"

        # The legal neighbour: an ordinary key is accepted and reaches the next invoke.
        _reconfigure(lam, fn, {"CONFIGURED_VAR": "second"})
        assert _call(lam, fn, runtime).get("configured") == "second", (
            f"{runtime}: the updated CONFIGURED_VAR did not reach os.environ"
        )

        got = _refusal(lambda n=fn: lam.update_function_configuration(
            FunctionName=n, Environment={"Variables": {
                "CONFIGURED_VAR": "third", "AWS_LAMBDA_FUNCTION_NAME": "renamed"}}))
        assert got == ("InvalidParameterValueException", _REFUSAL), (
            f"{runtime}: overriding a reserved key answered {got!r}"
        )
        stored = lam.get_function_configuration(FunctionName=fn)["Environment"]["Variables"]
        assert stored == {"CONFIGURED_VAR": "second"}, (
            f"{runtime}: after the refused update the configuration holds {stored!r}"
        )
        after = _call(lam, fn, runtime)
        assert (after.get("function_name"), after.get("configured")) == (fn, "second"), (
            f"{runtime}: after the refused update the handler saw function name "
            f"{after.get('function_name')!r} and CONFIGURED_VAR {after.get('configured')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
