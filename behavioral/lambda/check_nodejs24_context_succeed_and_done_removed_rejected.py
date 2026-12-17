"""nodejs24-context-succeed-and-done-removed-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs24-context-succeed-and-done-removed-rejected"
GROUP = "nodejs-handlers"
SERVICES = ["lambda"]

# A two-argument handler that completes through the legacy context methods, or returns.
_SOURCE = """\
export const handler = (event, context) => {
  const result = { square: event.n * event.n, via: event.via };
  if (event.via === "succeed") {
    context.succeed(result);
    return;
  }
  if (event.via === "done") {
    context.done(null, result);
    return;
  }
  return result;
};
"""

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


def _zip_module(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.mjs", source)
    return buf.getvalue()


def _bare_role(ctx) -> str:
    """An assumable execution role with no policy; the handler reaches no other service."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ctxm-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _deploy(ctx, lam, logs, role: str, runtime: str) -> str:
    name = ctx.unique_name("sim2real-ctxm-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime=runtime, Handler="index.handler", Role=role,
                Code={"ZipFile": _zip_module(_SOURCE)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # Lambda refuses a just-created role until IAM has propagated it.
            if (err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]
                    or attempt == 9):
                raise
            time.sleep(min(2 * 2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name


def _call(lam, name: str, event: dict):
    resp = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
    return resp["StatusCode"], resp.get("FunctionError"), json.loads(resp["Payload"].read())


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """nodejs24.x no longer provides context.succeed and context.done: a handler completing
    through either fails as an Unhandled TypeError, while nodejs22.x serves the same package.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/nodejs-context.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _bare_role(ctx)

    legacy = _deploy(ctx, lam, logs, role, "nodejs22.x")
    for via in ("succeed", "done"):
        got = _call(lam, legacy, {"n": 9, "via": via})
        assert got == (200, None, {"square": 81, "via": via}), (
            f"nodejs22.x completing through context.{via} answered {got!r}, expected square 81"
        )

    fn = _deploy(ctx, lam, logs, role, "nodejs24.x")
    got = _call(lam, fn, {"n": 9, "via": "return"})
    assert got == (200, None, {"square": 81, "via": "return"}), (
        f"nodejs24.x returning its result answered {got!r}, expected square 81"
    )
    for via in ("succeed", "done"):
        status, error, payload = _call(lam, fn, {"n": 9, "via": via})
        assert (status, error) == (200, "Unhandled"), (
            f"nodejs24.x calling context.{via} answered status {status!r}, function error "
            f"{error!r}, expected 200 and 'Unhandled'; payload {payload!r}"
        )
        got = (payload.get("errorType"), payload.get("errorMessage"))
        assert got == ("TypeError", f"context.{via} is not a function"), (
            f"nodejs24.x calling context.{via} reported {got!r}; payload {payload!r}"
        )
        assert "square" not in payload, f"context.{via} still delivered a result: {payload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
