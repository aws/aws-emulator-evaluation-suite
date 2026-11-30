"""get-function-scaling-config-qualifier-over-128-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-function-scaling-config-qualifier-over-128-chars-rejected"
GROUP = "scaling-config-qualifier-bounds"
SERVICES = ["lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", "def main(event, context):\n    return 1\n")
    return buf.getvalue()


def _answer(fn):
    """The ``(code, message)`` pair a refused call carries; an accepted call raises."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {resp!r}")


def _guarded(fn, *gone_codes):
    """A cleanup that tolerates only the named not-found codes and raises on anything else."""
    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return go


def _make_function(lam, name, role_arn):
    """Create the function, retrying a bounded number of times while the role propagates."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.main",
                Code={"ZipFile": _zip()}, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("Lambda never accepted the new execution role")


def _until_active(lam, name):
    for _ in range(40):
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        time.sleep(1)
    raise AssertionError(f"{name!r} did not become Active; last state {state!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetFunctionScalingConfig rejects a 129-character version qualifier as too long, while a
    128-character one passes validation and is answered as an unknown version of the function.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-scq-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-scq-fn-")
    _make_function(lam, name, role_arn)
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    _until_active(lam, name)
    version = lam.publish_version(FunctionName=name)["Version"]
    assert version == "1", f"the first published version was {version!r}"

    # Control: the real version resolves; a function without a capacity provider is refused for
    # that reason, not for its qualifier.
    real = _answer(lambda: lam.get_function_scaling_config(FunctionName=name, Qualifier=version))
    assert real == ("AccessDeniedException",
                    "The function provided by the arn does not contain a capacity provider "
                    "configuration"), f"the published version gave {real!r}"

    at_limit = "9" * 128
    beyond = "9" * 129

    got = _answer(lambda: lam.get_function_scaling_config(FunctionName=name, Qualifier=beyond))
    want = ("ValidationException",
            f"1 validation error detected: Value '{beyond}' at 'qualifier' failed to satisfy "
            "constraint: Member must have length less than or equal to 128")
    assert got == want, f"a 129-character qualifier gave {got!r}, expected {want!r}"

    edge = _answer(lambda: lam.get_function_scaling_config(FunctionName=name, Qualifier=at_limit))
    assert edge[0] != "ValidationException", (
        f"a 128-character qualifier must pass validation; it was refused with {edge!r}"
    )
    assert edge == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"a 128-character qualifier naming no version gave {edge!r}"
    )

    versions = [
        v["Version"]
        for page in lam.get_paginator("list_versions_by_function").paginate(FunctionName=name)
        for v in page["Versions"]
    ]
    assert sorted(versions) == ["$LATEST", "1"], (
        f"the refused reads must not change the function's versions; listed {versions!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
