"""add-permission-qualifier-over-128-characters-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-qualifier-over-128-characters-rejected"
GROUP = "permissions"
SERVICES = ["lambda"]

_HANDLER_SOURCE = (
    "def handler(event, context):\n"
    "    return {'alias': context.invoked_function_arn.rsplit(':', 1)[-1]}\n"
)
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER_SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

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
    """Delete ``name`` until it reads absent ``reads`` times in a row; raise if it returns."""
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _create_function(lam, name: str, role_arn: str) -> dict:
    """CreateFunction, retrying only while the new role is not yet assumable (IAM propagation)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _package()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != _ROLE_NOT_READY:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _statement_ids(lam, name: str, qualifier: str | None) -> list:
    kwargs = {"FunctionName": name}
    if qualifier is not None:
        kwargs["Qualifier"] = qualifier
    policy = json.loads(lam.get_policy(**kwargs)["Policy"])
    return sorted(s["Sid"] for s in policy["Statement"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """AddPermission scopes a grant to an alias whose name is exactly 128 characters and that alias
    serves invocations, while a 129-character Qualifier is refused and adds no statement anywhere.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-fn-")
    role = ctx.unique_name("sim2real-behav-role-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    version = lam.publish_version(FunctionName=fn)["Version"]
    alias = ("a" + fn.replace("sim2real", "").replace("-", "") + "z" * 128)[:128]
    assert len(alias) == 128, f"alias name built to {len(alias)} characters, not 128"
    lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=version)
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=alias),
                             "ResourceNotFoundException"))

    # Positive control: the qualifier at its 128-character limit.
    granted = lam.add_permission(
        FunctionName=fn, Qualifier=alias, StatementId="at-limit",
        Action="lambda:InvokeFunction", Principal=ctx.account,
    )
    statement = json.loads(granted["Statement"])
    assert statement["Resource"].endswith(f":function:{fn}:{alias}"), (
        f"the at-limit grant names resource {statement['Resource']!r}, not the alias"
    )
    assert _statement_ids(lam, fn, alias) == ["at-limit"], (
        f"the alias policy holds {_statement_ids(lam, fn, alias)!r}, expected ['at-limit']"
    )

    out = lam.invoke(FunctionName=fn, Qualifier=alias, Payload=b"{}")
    assert out.get("FunctionError") is None, f"invoking the alias failed: {out['Payload'].read()!r}"
    body = json.loads(out["Payload"].read())
    assert body == {"alias": alias}, f"the alias invocation answered {body!r}"

    over = alias + "z"
    got = _refusal(lambda: lam.add_permission(
        FunctionName=fn, Qualifier=over, StatementId="over-limit",
        Action="lambda:InvokeFunction", Principal=ctx.account,
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'qualifier' failed to satisfy "
        "constraint: Member must have length less than or equal to 128",
    ), f"a 129-character Qualifier drew {got!r}"

    assert _statement_ids(lam, fn, alias) == ["at-limit"], (
        f"after the refusal the alias policy holds {_statement_ids(lam, fn, alias)!r}"
    )
    unqualified = _refusal(lambda: lam.get_policy(FunctionName=fn))
    assert unqualified == (
        "ResourceNotFoundException", "The resource you requested does not exist."
    ), f"the unqualified function policy read answered {unqualified!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
