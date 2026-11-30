"""durable-retention-days-outside-range-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'durable-retention-days-outside-range-rejected'
GROUP = 'durable-config'
SERVICES = ['lambda']

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _drop(undo, *gone_codes: str):
    """Cleanup callable: ``undo()``, tolerating only the codes that mean already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an acceptance is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted but should have been refused: {out!r}")


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-durret-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create(lam, name: str, role: str, durable: dict) -> dict:
    """CreateFunction, retrying only while the fresh role is not yet assumable."""
    for attempt in range(8):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="app.handler",
                Code={"ZipFile": _zip_bytes()}, DurableConfig=durable,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("the execution role never became assumable by Lambda")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A durable function's history retention must be 1..90 days: both bounds are accepted
    and read back, while 0 and 91 are refused and leave no function behind.
    """
    lam = ctx.client("lambda")
    raw = ctx.client("lambda", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    role = _make_role(ctx, iam)

    accepted = {}
    for days in (1, 90):
        name = ctx.unique_name("sim2real-durret-")
        ctx.on_cleanup(_drop(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
        made = _create(lam, name, role, {"ExecutionTimeout": 900, "RetentionPeriodInDays": days})
        assert made["DurableConfig"]["RetentionPeriodInDays"] == days, (
            f"CreateFunction echoed {made.get('DurableConfig')!r} for retention {days}"
        )
        accepted[days] = name

    for days, name in accepted.items():
        read = lam.get_function_configuration(FunctionName=name)
        assert read.get("DurableConfig", {}).get("RetentionPeriodInDays") == days, (
            f"GetFunctionConfiguration reports {read.get('DurableConfig')!r}, expected retention {days}"
        )

    for days, bound in ((0, "greater than or equal to 1"), (91, "less than or equal to 90")):
        name = ctx.unique_name("sim2real-durret-")
        ctx.on_cleanup(_drop(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
        got = _refusal(lambda n=name, d=days: raw.create_function(
            FunctionName=n, Runtime="python3.13", Role=role, Handler="app.handler",
            Code={"ZipFile": _zip_bytes()},
            DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": d},
            Tags={"sim2real": CHECK},
        ))
        expected = (
            "ValidationException",
            f"1 validation error detected: Value '{days}' at 'durableConfig.retentionPeriodInDays' "
            f"failed to satisfy constraint: Member must have value {bound}",
        )
        assert got == expected, f"retention {days}: expected {expected!r}, got {got!r}"
        absent = _refusal(lambda n=name: lam.get_function(FunctionName=n))
        assert absent == (
            "ResourceNotFoundException",
            f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}",
        ), (
            f"a function refused for retention {days} is readable: {absent!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
