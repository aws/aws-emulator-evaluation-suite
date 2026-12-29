"""put-function-concurrency-on-a-version-qualified-name-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-function-concurrency-on-a-version-qualified-name-rejected"
GROUP = "concurrency"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_UNQUALIFIED_ONLY = (
    "This operation is permitted on Lambda functions only. Aliases and versions do not support "
    "this operation. Please specify either a function name or an unqualified function ARN."
)
_SOURCE = "def handler(event, context):\n    return {'ran': True}\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _published_function(ctx, lam, name: str) -> str:
    """Create the function with version 1 published; return that version's number."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-pcq-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    created = None
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _package()}, Publish=True, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is refused until Lambda can assume it.
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert created is not None, "the new execution role never became usable by Lambda"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    # A new function's first published version is "1".
    assert created["Version"] == "1", f"Publish=True on create answered {created['Version']!r}"
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 60)))
    while True:
        conf = lam.get_function_configuration(FunctionName=name, Qualifier=created["Version"])
        if conf["State"] == "Active":
            assert conf["Version"] == "1", f"version 1 reads back as {conf['Version']!r}"
            break
        assert time.monotonic() < deadline, f"version stayed in state {conf['State']!r}"
        time.sleep(2)
    return created["Version"]


def _throttle_answer(lam, name: str, qualifier: str, attempts: int = 8) -> tuple[str, str]:
    """Invoke until the new reservation refuses it; return that (code, message), bounded."""
    for attempt in range(attempts):
        try:
            lam.invoke(FunctionName=name, Qualifier=qualifier, Payload=b"{}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "TooManyRequestsException":
                return "TooManyRequestsException", exc.response["Error"].get("Message", "")
            raise
        # The reservation may take a moment to reach the invoke path.
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"{qualifier!r} kept running after its function reserved 0 executions")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Reserved concurrency belongs to the function, not a version: a version-qualified name is
    refused and leaves no reservation, while the unqualified reservation of 0 throttles the version.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-pcq-")
    version = _published_function(ctx, lam, name)

    got = _refusal(lambda: lam.put_function_concurrency(
        FunctionName=f"{name}:{version}", ReservedConcurrentExecutions=0))
    want = ("InvalidParameterValueException", _UNQUALIFIED_ONLY)
    assert got == want, f"a version-qualified PutFunctionConcurrency answered {got!r}"

    unset = lam.get_function_concurrency(FunctionName=name)
    assert "ReservedConcurrentExecutions" not in unset, (
        f"the refused request left a reservation: {unset.get('ReservedConcurrentExecutions')!r}"
    )

    put = lam.put_function_concurrency(FunctionName=name, ReservedConcurrentExecutions=0)
    assert put["ReservedConcurrentExecutions"] == 0, f"unqualified put answered {put!r}"
    read = lam.get_function_concurrency(FunctionName=name)
    assert read.get("ReservedConcurrentExecutions") == 0, (
        f"GetFunctionConcurrency after the unqualified put read {read!r}"
    )

    throttled = _throttle_answer(lam, name, version)
    assert throttled == ("TooManyRequestsException", "Rate Exceeded."), (
        f"invoking version {version} under a reservation of 0 answered {throttled!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
