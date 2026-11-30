"""create-function-handler-with-whitespace-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-handler-with-whitespace-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = (
    "def entry(event, context):\n"
    "    return {'echo': event.get('word'), 'via': 'entry'}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _create_with_role_retry(lam, **kwargs):
    """CreateFunction, waiting out a just-created role Lambda cannot assume yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a Handler containing whitespace and creates nothing, while the same
    request with a whitespace-free Handler creates a function that runs the named entry point.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-hws-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    code = _zip(_SOURCE)
    good = ctx.unique_name("sim2real-hws-ok-")
    bad = ctx.unique_name("sim2real-hws-bad-")
    common = dict(Runtime="python3.12", Role=role_arn, Code={"ZipFile": code}, Timeout=10,
                  Tags={"sim2real": CHECK})

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{good}"))
    _create_with_role_retry(lam, FunctionName=good, Handler="app.entry", **common)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=good),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=good, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    out = lam.invoke(FunctionName=good, Payload=json.dumps({"word": "kiwi"}).encode())
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the control function errored: {body!r}"
    assert body == {"echo": "kiwi", "via": "entry"}, f"the control function returned {body!r}"

    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=bad),
                             "ResourceNotFoundException"))
    spaced = "app entry"
    got = _refusal(lambda: lam.create_function(FunctionName=bad, Handler=spaced, **common))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{spaced}' at 'handler' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [^\\s]+",
    ), f"a Handler with a space was refused with {got!r}"

    missing = _refusal(lambda: lam.get_function(FunctionName=bad))
    assert missing == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad}",
    ), f"after the refused create, GetFunction on its name answered {missing!r}"

    cfg = lam.get_function_configuration(FunctionName=good)
    assert cfg["Handler"] == "app.entry", f"the control function's Handler is {cfg['Handler']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
