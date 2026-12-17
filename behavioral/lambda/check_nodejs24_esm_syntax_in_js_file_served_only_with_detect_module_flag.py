"""nodejs24-esm-syntax-in-js-file-served-only-with-detect-module-flag."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs24-esm-syntax-in-js-file-served-only-with-detect-module-flag"
GROUP = "nodejs-modules"
SERVICES = ["lambda"]

# ES module syntax in a .js file with no package.json declaring "type": "module".
_HANDLER_JS = (
    "const label = 'esm';\n"
    "export const handler = async (event) => ({ kind: label, words: event.text.split(' ').length });\n"
)
_DETECT = {"Variables": {"NODE_OPTIONS": "--experimental-detect-module"}}

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _code() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", _HANDLER_JS)
    return buf.getvalue()


def _trust_only_role(ctx) -> str:
    """An execution role carrying no permissions; the function needs none."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dtm-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _make_function(ctx, lam, logs, role: str) -> str:
    name = ctx.unique_name("sim2real-dtm-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="nodejs24.x", Handler="index.handler", Role=role,
                Code={"ZipFile": _code()}, Timeout=10, MemorySize=128, Environment=_DETECT,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # Until IAM propagates the new role, Lambda reports it cannot assume it.
            if (err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]
                    or attempt == 9):
                raise
            time.sleep(min(2 * 2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name


def _configure(lam, name: str, environment: dict) -> None:
    lam.update_function_configuration(FunctionName=name, Environment=environment)
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _run_once(lam, name: str, event: dict):
    resp = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
    return resp["StatusCode"], resp.get("FunctionError"), json.loads(resp["Payload"].read())


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """nodejs24.x loads a .js handler written as an ES module only when NODE_OPTIONS carries
    --experimental-detect-module; without the flag it is CommonJS and the invoke fails Unhandled.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/nodejs-handler.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = _make_function(ctx, lam, logs, _trust_only_role(ctx))
    event = {"text": "one two three four"}
    served = (200, None, {"kind": "esm", "words": 4})

    got = _run_once(lam, fn, event)
    assert got == served, f"with detection on the handler answered {got!r}, expected {served!r}"

    _configure(lam, fn, {"Variables": {}})
    status, error, payload = _run_once(lam, fn, event)
    assert (status, error) == (200, "Unhandled"), (
        f"without detection the invoke answered status {status!r}, function error {error!r}, "
        f"expected 200 and 'Unhandled'; payload {payload!r}"
    )
    got = (payload.get("errorType"), payload.get("errorMessage"))
    assert got == ("Runtime.UserCodeSyntaxError", "SyntaxError: Unexpected token 'export'"), (
        f"without detection the invoke reported {got!r}; payload {payload!r}"
    )
    env = lam.get_function_configuration(FunctionName=fn).get("Environment", {})
    assert "NODE_OPTIONS" not in env.get("Variables", {}), f"the flag is still set: {env!r}"

    _configure(lam, fn, _DETECT)
    got = _run_once(lam, fn, event)
    assert got == served, f"with detection restored the handler answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
