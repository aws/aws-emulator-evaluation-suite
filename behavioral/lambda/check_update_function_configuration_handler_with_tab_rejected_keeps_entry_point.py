"""update-function-configuration-handler-with-tab-rejected-keeps-entry-point."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-configuration-handler-with-tab-rejected-keeps-entry-point"
GROUP = "validation"
SERVICES = ["lambda"]

# Two entry points in one module: the handler string alone decides which one runs.
_MODULE = (
    "def first(event, context):\n"
    "    return {'ran': 'first', 'n': event['n'] * 2}\n"
    "\n"
    "def second(event, context):\n"
    "    return {'ran': 'second', 'n': event['n'] + 100}\n"
)
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("svc.py", _MODULE)
    return raw.getvalue()


def _undo(fn, gone_code: str):
    """Cleanup calling ``fn``; any error other than ``gone_code`` propagates."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return go


def _drain_log_group(logs, group: str, *, quiet_reads: int = 3, pause_s: float = 5.0,
                     limit_s: float = 120.0) -> None:
    """Remove ``group`` and keep removing it until it stays absent for ``quiet_reads`` reads."""
    stop_at = time.monotonic() + limit_s
    quiet = 0
    while quiet < quiet_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < quiet_reads:
            if time.monotonic() > stop_at:
                raise AssertionError(f"{group} was still being recreated after {limit_s}s")
            time.sleep(pause_s)


def _rejected(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; raises if it is accepted."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call was accepted: {resp!r}")


def _call(lam, name: str, n: int) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=json.dumps({"n": n}).encode())
    payload = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"invoke errored: {payload!r}"
    return payload


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionConfiguration refuses a Handler holding a tab and leaves the function running
    its old entry point; a whitespace-free Handler then switches which entry point runs.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-htab-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-htab-fn-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn}"))
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.12", Role=arn,
                                Handler="svc.first", Code={"ZipFile": _package()},
                                Timeout=10, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is assumable by Lambda only once IAM has propagated it.
            if "cannot be assumed" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    before = _call(lam, fn, 21)
    assert before == {"ran": "first", "n": 42}, f"the initial entry point returned {before!r}"

    tabbed = "svc.\tsecond"
    got = _rejected(lambda: lam.update_function_configuration(FunctionName=fn, Handler=tabbed))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{tabbed}' at 'handler' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [^\\s]+",
    ), f"a Handler holding a tab was refused with {got!r}"

    kept = lam.get_function_configuration(FunctionName=fn)
    assert kept["Handler"] == "svc.first", f"after the refusal Handler reads {kept['Handler']!r}"
    still = _call(lam, fn, 5)
    assert still == {"ran": "first", "n": 10}, f"after the refusal the function returned {still!r}"

    lam.update_function_configuration(FunctionName=fn, Handler="svc.second")
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    moved = lam.get_function_configuration(FunctionName=fn)
    assert moved["Handler"] == "svc.second", f"the legal update left Handler {moved['Handler']!r}"
    after = _call(lam, fn, 5)
    assert after == {"ran": "second", "n": 105}, f"after the legal update it returned {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
