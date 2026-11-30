"""s3-invoke-grant-on-the-unqualified-function-does-not-cover-its-alias."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-invoke-grant-on-the-unqualified-function-does-not-cover-its-alias"
GROUP = "validation-boundary"
SERVICES = ["lambda", "s3"]

_ALIAS = "live"
_NO_POLICY = ("ResourceNotFoundException", "The resource you requested does not exist.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A resource policy belongs to one qualifier: an S3 grant on the unqualified function leaves
    GetPolicy on its alias ResourceNotFoundException, and an alias grant names the alias ARN only.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
    """
    lam = ctx.client("lambda")
    bucket = ctx.unique_name("sim2real-xsvc-etl-")
    fn, fn_arn = _function(ctx)
    version = lam.publish_version(FunctionName=fn)["Version"]
    lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=version)
    alias_arn = f"{fn_arn}:{_ALIAS}"

    grant = {"Action": "lambda:InvokeFunction", "Principal": "s3.amazonaws.com",
             "SourceArn": f"arn:aws:s3:::{bucket}", "SourceAccount": ctx.account}
    lam.add_permission(FunctionName=fn, StatementId="s3invoke", **grant)
    base = json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]
    assert [(s["Sid"], s["Resource"]) for s in base] == [("s3invoke", fn_arn)], (
        f"the unqualified policy should hold one statement on {fn_arn}, got {base!r}"
    )
    got = _error(lambda: lam.get_policy(FunctionName=fn, Qualifier=_ALIAS))
    assert got == _NO_POLICY, (
        f"GetPolicy on alias {_ALIAS!r} after an unqualified-only grant answered {got!r}, "
        f"expected {_NO_POLICY!r}"
    )

    # Granting the alias creates its own policy, naming the alias ARN, and leaves the base untouched.
    lam.add_permission(FunctionName=fn, Qualifier=_ALIAS, StatementId="s3invoke-live", **grant)
    on_alias = json.loads(lam.get_policy(FunctionName=fn, Qualifier=_ALIAS)["Policy"])["Statement"]
    assert [(s["Sid"], s["Resource"]) for s in on_alias] == [("s3invoke-live", alias_arn)], (
        f"the alias policy should hold one statement on {alias_arn}, got {on_alias!r}"
    )
    base = json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]
    assert [s["Sid"] for s in base] == ["s3invoke"], f"the alias grant changed the base policy: {base!r}"
    got = _error(lambda: lam.get_policy(FunctionName=fn, Qualifier=version))
    assert got == _NO_POLICY, (
        f"GetPolicy on version {version}, which the alias points at, answered {got!r}, expected {_NO_POLICY!r}"
    )


_SRC = "def handler(event, context):\n    return {'ok': True}\n"
_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]})


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _gone_ok(fn) -> None:
    """A teardown step: a not-found answer means already gone; any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NoSuchEntity"):
            raise


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.py", _SRC)
    return buf.getvalue()


def _function(ctx) -> tuple[str, str]:
    """A tagged function with its own policy-free role, Active; returns (name, unqualified ARN)."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    name = ctx.unique_name("sim2real-xsvc-fn-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                    Tags=[{"Key": "sim2real:managed", "Value": "true"}])
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=name)))
    role_arn = iam.get_role(RoleName=name)["Role"]["Arn"]
    deadline = time.monotonic() + 90.0
    while True:
        try:
            arn = lam.create_function(FunctionName=name, Runtime="python3.12", Handler="index.handler",
                                      Role=role_arn, Code={"ZipFile": _zip()},
                                      Tags={"sim2real:managed": "true"})["FunctionArn"]
            break
        except ClientError as exc:
            # A fresh role is not assumable for some seconds; that is the one retried refusal.
            if "assumed" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(4.0)
    ctx.on_cleanup(lambda: _gone_ok(lambda: lam.delete_function(FunctionName=name)))
    deadline = time.monotonic() + 120.0
    while True:
        if lam.get_function_configuration(FunctionName=name).get("State") == "Active":
            return name, arn
        if time.monotonic() >= deadline:
            raise AssertionError(f"function {name} did not become Active within 120s")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
