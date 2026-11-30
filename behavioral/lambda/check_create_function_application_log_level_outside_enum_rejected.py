"""create-function-application-log-level-outside-enum-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-application-log-level-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_CODE = "import logging\n\ndef handler(event, context):\n    logging.getLogger().debug('x')\n    return 1\n"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_UNASSUMABLE = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("logmain.py", _CODE)
    return out.getvalue()


def _error_of(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _create_after_role_settles(lam, **request) -> dict:
    """CreateFunction, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _UNASSUMABLE:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _all_names(lam) -> set[str]:
    seen: set[str] = set()
    for page in lam.get_paginator("list_functions").paginate():
        seen.update(f["FunctionName"] for f in page["Functions"])
    return seen


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses a JSON LoggingConfig whose ApplicationLogLevel is outside its enum and
    creates nothing; the same request with TRACE creates a function that keeps TRACE.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-loglevel-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    base = {
        "Runtime": "python3.13",
        "Role": role_arn,
        "Handler": "logmain.handler",
        "Code": {"ZipFile": _zip()},
        "Tags": {"sim2real": CHECK},
    }

    kept = ctx.unique_name("sim2real-loglevel-ok-")
    created = _create_after_role_settles(
        lam, FunctionName=kept, LoggingConfig={"LogFormat": "JSON", "ApplicationLogLevel": "TRACE"}, **base
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=kept), "ResourceNotFoundException"))
    assert created["LoggingConfig"].get("ApplicationLogLevel") == "TRACE", (
        f"CreateFunction with TRACE answered LoggingConfig {created['LoggingConfig']!r}"
    )

    dropped = ctx.unique_name("sim2real-loglevel-bad-")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=dropped), "ResourceNotFoundException"))
    got = _error_of(
        lambda: lam.create_function(
            FunctionName=dropped,
            LoggingConfig={"LogFormat": "JSON", "ApplicationLogLevel": "VERBOSE"},
            **base,
        )
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value 'VERBOSE' at 'loggingConfig.applicationLogLevel' "
        "failed to satisfy constraint: Member must satisfy enum value set: "
        "[FATAL, TRACE, WARN, ERROR, INFO, DEBUG]",
    )
    assert got == want, f"ApplicationLogLevel VERBOSE was answered {got!r}, expected {want!r}"

    listed: set[str] = set()
    for attempt in range(10):
        listed = _all_names(lam)
        if kept in listed:
            break
        time.sleep(min(2 ** attempt, 8))
    assert kept in listed, "ListFunctions never listed the function created with TRACE"
    assert dropped not in listed, "ListFunctions lists the function whose log level was refused"

    logging_cfg = lam.get_function_configuration(FunctionName=kept)["LoggingConfig"]
    assert logging_cfg.get("ApplicationLogLevel") == "TRACE", (
        f"GetFunctionConfiguration reported ApplicationLogLevel {logging_cfg.get('ApplicationLogLevel')!r}"
    )
    assert logging_cfg.get("LogFormat") == "JSON", (
        f"GetFunctionConfiguration reported LogFormat {logging_cfg.get('LogFormat')!r}, expected 'JSON'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
