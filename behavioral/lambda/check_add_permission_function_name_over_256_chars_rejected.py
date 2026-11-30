"""add-permission-function-name-over-256-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-function-name-over-256-chars-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return event\n"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("echo.py", _SOURCE)
    return buf.getvalue()


def _own_role(ctx, iam) -> str:
    """An execution role trusted by Lambda; its teardown is registered before it is returned."""
    name = ctx.unique_name("sim2real-perm256-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, waiting out the window in which a new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="echo.handler",
                Code={"ZipFile": _archive()}, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            assumable = "cannot be assumed" not in exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or assumable:
                raise
            if attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; back off and retry the create.
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


def _sids(lam, fn: str) -> set[str]:
    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    return {s["Sid"] for s in policy["Statement"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission bounds FunctionName at 256 characters: a qualified ARN of 257 is refused by
    validation, one of exactly 256 passes it, and neither adds a statement to the policy.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role_arn = _own_role(ctx, iam)
    fn = ctx.unique_name("sim2real-perm256-fn-")
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    grant = {"Action": "lambda:InvokeFunction", "Principal": ctx.account}
    lam.add_permission(FunctionName=arn, StatementId="sim2real-control", **grant)
    assert _sids(lam, fn) == {"sim2real-control"}, f"policy after the control grant: {_sids(lam, fn)!r}"

    # Pad the qualifier so the whole ARN lands exactly on, then one past, the length bound.
    stem = f"{arn}:q"
    at_bound = stem + "a" * (256 - len(stem))
    over = at_bound + "a"
    assert (len(at_bound), len(over)) == (256, 257), (len(at_bound), len(over))

    got = _refusal(lambda: lam.add_permission(FunctionName=over, StatementId="sim2real-over", **grant))
    assert got == ("ValidationException",
                   f"1 validation error detected: Value '{over}' at 'functionName' failed to satisfy "
                   "constraint: Member must have length less than or equal to 256"), (
        f"a 257-character FunctionName was answered {got!r}"
    )

    got = _refusal(lambda: lam.add_permission(FunctionName=at_bound, StatementId="sim2real-at", **grant))
    assert got[0] != "ValidationException", (
        f"a 256-character FunctionName failed request validation: {got!r}"
    )
    assert got == ("ResourceNotFoundException", f"Cannot find alias arn: {at_bound}"), (
        f"a 256-character FunctionName naming no alias was answered {got!r}"
    )

    assert _sids(lam, fn) == {"sim2real-control"}, (
        f"refused grants changed the policy statements to {_sids(lam, fn)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
