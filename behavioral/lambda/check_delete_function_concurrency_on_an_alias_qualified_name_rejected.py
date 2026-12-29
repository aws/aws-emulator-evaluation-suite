"""delete-function-concurrency-on-an-alias-qualified-name-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-function-concurrency-on-an-alias-qualified-name-rejected"
GROUP = "concurrency"
SERVICES = ["lambda"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_FUNCTION_ONLY = (
    "This operation is permitted on Lambda functions only. Aliases and versions do not support "
    "this operation. Please specify either a function name or an unqualified function ARN."
)
_CODE = "def handler(event, context):\n    return {'served': event.get('n')}\n"
_ALIAS = "stable"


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _CODE)
    return buf.getvalue()


def _function_with_alias(ctx, lam, name: str) -> str:
    """Create the function, publish version 1 and point the alias at it; return the version."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dcq-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    made = None
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip()}, Publish=True, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is refused until Lambda can assume it.
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert made is not None, "the new execution role never became usable by Lambda"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    # A new function's first published version is "1".
    assert made["Version"] == "1", f"Publish=True on create answered {made['Version']!r}"
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 60)))
    while lam.get_function_configuration(FunctionName=name,
                                         Qualifier=made["Version"])["State"] != "Active":
        assert time.monotonic() < deadline, "version 1 never reached the Active state"
        time.sleep(2)
    lam.create_alias(FunctionName=name, Name=_ALIAS, FunctionVersion=made["Version"])
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=name, Name=_ALIAS),
                             "ResourceNotFoundException"))
    return made["Version"]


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


def _invoke_once_served(lam, name: str, attempts: int = 8) -> dict:
    """Invoke the alias until the lifted reservation lets it run; bounded backoff."""
    last = None
    for attempt in range(attempts):
        try:
            return lam.invoke(FunctionName=name, Qualifier=_ALIAS, Payload=b'{"n": 7}')
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException":
                raise
            last = exc.response["Error"]
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the alias stayed throttled after the reservation was deleted: {last!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting reserved concurrency through an alias is refused and the reservation of 0 keeps
    throttling the alias; the unqualified delete lifts it and the alias runs its version again.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-dcq-")
    version = _function_with_alias(ctx, lam, name)

    lam.put_function_concurrency(FunctionName=name, ReservedConcurrentExecutions=0)
    before = _throttle_answer(lam, name, _ALIAS)
    assert before == ("TooManyRequestsException", "Rate Exceeded."), (
        f"the alias under a reservation of 0 answered {before!r}"
    )

    got = _refused(lambda: lam.delete_function_concurrency(FunctionName=f"{name}:{_ALIAS}"))
    assert got == ("InvalidParameterValueException", _FUNCTION_ONLY), (
        f"an alias-qualified DeleteFunctionConcurrency answered {got!r}"
    )
    kept = lam.get_function_concurrency(FunctionName=name)
    assert kept.get("ReservedConcurrentExecutions") == 0, (
        f"the refused delete changed the reservation: {kept!r}"
    )
    still = _refused(lambda: lam.invoke(FunctionName=name, Qualifier=_ALIAS, Payload=b"{}"))
    assert still == ("TooManyRequestsException", "Rate Exceeded."), (
        f"after the refused delete the alias answered {still!r}"
    )

    lam.delete_function_concurrency(FunctionName=name)
    cleared = lam.get_function_concurrency(FunctionName=name)
    assert "ReservedConcurrentExecutions" not in cleared, (
        f"the unqualified delete left {cleared.get('ReservedConcurrentExecutions')!r}"
    )
    served = _invoke_once_served(lam, name)
    body = json.loads(served["Payload"].read())
    assert "FunctionError" not in served, f"the alias invocation failed: {body!r}"
    assert body == {"served": 7}, f"the alias invocation returned {body!r}"
    assert served["ExecutedVersion"] == version == "1", (
        f"the alias ran version {served['ExecutedVersion']!r}, expected '1'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
