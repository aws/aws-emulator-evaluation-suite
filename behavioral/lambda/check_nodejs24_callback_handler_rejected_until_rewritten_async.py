"""nodejs24-callback-handler-rejected-until-rewritten-async."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs24-callback-handler-rejected-until-rewritten-async"
GROUP = "nodejs-handlers"
SERVICES = ["lambda"]

_CALLBACK_SRC = """\
export const handler = (event, context, callback) => {
  callback(null, { product: event.x * event.y });
};
"""

_ASYNC_SRC = """\
export const handler = async (event) => {
  return { product: event.x * event.y };
};
"""

_DEPRECATED_MESSAGE = (
    "ERROR: AWS Lambda has removed support for callback-based function handlers starting with"
    " Node.js 24. You need to modify this function to use a supported handler signature to use"
    " Node.js 24 or later. For more information see"
    " https://docs.aws.amazon.com/lambda/latest/dg/nodejs-handler.html."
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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.mjs", source)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    """A role Lambda may assume, with no permissions attached: the handlers call nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cbk-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role: str, runtime: str, source: str) -> str:
    name = ctx.unique_name("sim2real-cbk-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime=runtime, Handler="index.handler", Role=role,
                Code={"ZipFile": _package(source)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role takes a few seconds to become assumable by Lambda.
            if (err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]
                    or attempt == 9):
                raise
            time.sleep(min(2 * 2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name


def _invoke(lam, name: str, event: dict):
    resp = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
    return resp["StatusCode"], resp.get("FunctionError"), json.loads(resp["Payload"].read())


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On nodejs24.x a three-argument callback handler fails every invoke as an Unhandled function
    error, while the same code serves on nodejs22.x and an async rewrite serves on nodejs24.x.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/nodejs-handler.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _execution_role(ctx)
    event = {"x": 6, "y": 7}

    older = _function(ctx, lam, logs, role, "nodejs22.x", _CALLBACK_SRC)
    got = _invoke(lam, older, event)
    assert got == (200, None, {"product": 42}), (
        f"the callback handler on nodejs22.x answered {got!r}, expected (200, None, product 42)"
    )

    fn = _function(ctx, lam, logs, role, "nodejs24.x", _CALLBACK_SRC)
    status, error, payload = _invoke(lam, fn, event)
    assert (status, error) == (200, "Unhandled"), (
        f"the callback handler on nodejs24.x answered status {status!r} with function error "
        f"{error!r}, expected 200 and 'Unhandled'; payload {payload!r}"
    )
    got = (payload.get("errorType"), payload.get("errorMessage"))
    assert got == ("Runtime.CallbackHandlerDeprecated", _DEPRECATED_MESSAGE), (
        f"the callback handler on nodejs24.x reported {got!r}; full payload {payload!r}"
    )
    assert "product" not in payload, f"the refused handler still returned its result: {payload!r}"

    lam.update_function_code(FunctionName=fn, ZipFile=_package(_ASYNC_SRC))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    got = _invoke(lam, fn, event)
    assert got == (200, None, {"product": 42}), (
        f"the async rewrite on nodejs24.x answered {got!r}, expected (200, None, product 42)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
