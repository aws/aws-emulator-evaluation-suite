"""update-configuration-body-over-5120-bytes-rejected-before-env-limit."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-body-over-5120-bytes-rejected-before-env-limit"
GROUP = "function_config"
SERVICES = ["lambda"]

_ENV_BUDGET = 4096
_OVERSIZED_ENV = 5200
_CEILING = (
    "RequestEntityTooLargeException",
    "Request must be smaller than 5120 bytes for the UpdateFunctionConfiguration operation",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call()`` raises; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _variables(size: int, letter: str) -> dict:
    """Variables whose compact JSON is exactly ``size`` bytes, in values of ``letter``."""
    found: dict = {}
    index = 0
    while True:
        current = len(json.dumps(found, separators=(",", ":")))
        missing = size - current
        if missing <= 0:
            break
        key = f"K{index}"
        # A new pair costs its key and value plus four quotes, a colon and, after the first, a comma.
        overhead = len(key) + 5 + (1 if found else 0)
        found[key] = letter * max(1, min(900, missing - overhead))
        index += 1
    measured = len(json.dumps(found, separators=(",", ":")))
    assert measured == size, f"variables built to {measured} bytes, wanted {size}"
    return found


def _code_zip() -> bytes:
    """A deployment package holding one handler module written here."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", "def handler(event, context):\n    return {'ok': True}\n")
    return buffer.getvalue()


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _delete_function(lam, name: str) -> None:
    """Delete the function, then wait for a read to report it gone before its role goes."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable 120s after its delete")
        time.sleep(2)


def _create_with_new_role(ctx, lam, **kwargs) -> dict:
    """CreateFunction, retried while Lambda cannot yet assume the role this check just made."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 120.0))
    attempt = 0
    while True:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            pending = (err["Code"] == "InvalidParameterValueException"
                       and "cannot be assumed" in err.get("Message", ""))
            attempt += 1
            if not pending or attempt >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateFunctionConfiguration applies a full 4 KB environment, but a 5200-byte one is refused
    by the 5120-byte request ceiling, not the 4 KB environment rule, and changes nothing stored.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-cfgbody-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned Arn {role_arn!r}"
    )

    name = ctx.unique_name("sim2real-behav-cfgbody-")
    ctx.on_cleanup(lambda n=name: _delete_function(lam, n))
    _create_with_new_role(
        ctx, lam, FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _code_zip()}, Environment={"Variables": {"STAGE": "first"}},
        Tags={"sim2real": CHECK},
    )
    first = _until(lambda: lam.get_function_configuration(FunctionName=name),
                   lambda c: c.get("State") in ("Active", "Failed"), "a terminal State", 180)
    assert first["State"] == "Active", f"function State {first['State']!r}"

    full = _variables(_ENV_BUDGET, "a")
    lam.update_function_configuration(FunctionName=name, Environment={"Variables": full})
    applied = _until(lambda: lam.get_function_configuration(FunctionName=name),
                     lambda c: c.get("LastUpdateStatus") in ("Successful", "Failed"),
                     "a settled update", 120)
    assert applied["LastUpdateStatus"] == "Successful", (
        f"the {_ENV_BUDGET}-byte update ended {applied['LastUpdateStatus']!r}"
    )
    stored = applied.get("Environment", {}).get("Variables")
    assert stored == full, (
        f"stored variables differ from the {_ENV_BUDGET}-byte set: "
        f"{len(json.dumps(stored or {}, separators=(',', ':')))} bytes stored"
    )

    oversized = _variables(_OVERSIZED_ENV, "b")
    got = _error(lambda: lam.update_function_configuration(
        FunctionName=name, Environment={"Variables": oversized}))
    assert got == _CEILING, f"a {_OVERSIZED_ENV}-byte environment update drew {got!r}"

    after = lam.get_function_configuration(FunctionName=name)
    kept = after.get("Environment", {}).get("Variables")
    assert kept == full, (
        f"the refused update changed the stored variables: {sorted((kept or {}).keys())!r}"
    )
    assert after["RevisionId"] == applied["RevisionId"], (
        f"RevisionId moved from {applied['RevisionId']!r} to {after['RevisionId']!r} on a refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
