"""add-permission-statement-id-over-100-chars-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-statement-id-over-100-chars-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {outcome!r}")


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sidlen-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the execution role never became assumable by Lambda")


def _statement_ids(lam, fn: str) -> list[str]:
    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    return [s["Sid"] for s in policy["Statement"]]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission stores a statement whose StatementId is exactly 100 characters and refuses a
    101-character one with a length validation error, leaving the resource policy without it.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role_arn = _make_role(ctx, iam)
    fn = ctx.unique_name("sim2real-sidlen-fn-")
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _zip_bytes()}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    at_limit = ("sim2real-sid-" + "a" * 100)[:100]
    over_limit = ("sim2real-sid-" + "b" * 101)[:101]
    assert len(at_limit) == 100 and len(over_limit) == 101, "statement ids sized wrong"

    lam.add_permission(
        FunctionName=fn, StatementId=at_limit, Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceAccount=ctx.account,
    )
    stored = _statement_ids(lam, fn)
    assert stored == [at_limit], f"after the 100-character grant the policy held {stored!r}"

    got = _refusal(lambda: lam.add_permission(
        FunctionName=fn, StatementId=over_limit, Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceAccount=ctx.account,
    ))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over_limit}' at 'statementId' failed to satisfy "
        "constraint: Member must have length less than or equal to 100",
    )
    assert got == expected, f"a 101-character StatementId was answered {got!r}, expected {expected!r}"

    after = _statement_ids(lam, fn)
    assert after == [at_limit], f"after the refused grant the policy held {after!r}"

    lam.remove_permission(FunctionName=fn, StatementId=at_limit)
    gone = _refusal(lambda: lam.get_policy(FunctionName=fn))
    no_policy = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert gone == no_policy, (
        f"GetPolicy after removing the only statement answered {gone!r}, expected {no_policy!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
