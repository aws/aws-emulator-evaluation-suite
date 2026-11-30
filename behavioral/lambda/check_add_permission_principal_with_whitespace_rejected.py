"""add-permission-principal-with-whitespace-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-principal-with-whitespace-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_ASSUME = "The role defined for the function cannot be assumed by Lambda."


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", _SOURCE)
    return out.getvalue()


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _guarded(undo, *gone: str):
    """A cleanup that treats only the resource's own not-found codes as already deleted."""

    def step() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] in gone:
                return
            raise

    return step


def _remove_function(lam, name: str) -> None:
    """Delete the function and wait until a read no longer finds it, so its role outlives it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"function {name} still readable after its delete")


def _make_role(ctx, iam) -> str:
    """An execution role trusted only by Lambda, with no permissions attached."""
    name = ctx.unique_name("sim2real-perm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create(lam, **request):
    """CreateFunction, retried with backoff while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**request)
        except ClientError as err:
            e = err.response["Error"]
            if e["Code"] != "InvalidParameterValueException" or e.get("Message") != _ASSUME:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _statements(lam, name: str) -> list:
    return json.loads(lam.get_policy(FunctionName=name)["Policy"])["Statement"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission refuses a Principal containing whitespace and adds no statement, while
    the same grant with the principal written without the space is stored in the policy.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role_arn = _make_role(ctx, iam)
    fn = ctx.unique_name("sim2real-perm-fn-")

    _create(
        lam,
        FunctionName=fn,
        Runtime="python3.13",
        Role=role_arn,
        Handler="main.handler",
        Code={"ZipFile": _package()},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _remove_function(lam, fn))

    spaced = "s3.amazonaws .com"
    code, message = _refusal(
        lambda: lam.add_permission(
            FunctionName=fn,
            StatementId="spaced-principal",
            Action="lambda:InvokeFunction",
            Principal=spaced,
            SourceAccount=ctx.account,
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{spaced}' at 'principal' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [^\\s]+",
    )
    assert (code, message) == expected, f"refusal was {(code, message)!r}, expected {expected!r}"

    code, message = _refusal(lambda: lam.get_policy(FunctionName=fn))
    assert (code, message) == (
        "ResourceNotFoundException", "The resource you requested does not exist."
    ), f"policy read after the refusal gave {(code, message)!r}, expected no policy"

    added = lam.add_permission(
        FunctionName=fn,
        StatementId="plain-principal",
        Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com",
        SourceAccount=ctx.account,
    )
    stored = json.loads(added["Statement"])
    assert stored["Principal"] == {"Service": "s3.amazonaws.com"}, (
        f"granted statement names principal {stored['Principal']!r}"
    )

    statements = _statements(lam, fn)
    sids = sorted(s["Sid"] for s in statements)
    assert sids == ["plain-principal"], f"policy holds statements {sids!r}, expected the control only"
    assert statements[0]["Condition"] == {"StringEquals": {"AWS:SourceAccount": ctx.account}}, (
        "the stored statement lost its source-account condition: "
        f"{sorted(statements[0].get('Condition', {}))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
