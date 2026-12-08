"""create-alias-with-a-version-qualified-function-arn-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-with-a-version-qualified-function-arn-rejected"
GROUP = "aliases"
SERVICES = ["lambda"]


_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until it stays absent for ``reads`` consecutive reads; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _zip(body: str) -> bytes:
    """A deployment package holding one handler module whose source is ``body``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", body)
    return buf.getvalue()


def _handler(word: str) -> bytes:
    """A package whose handler answers ``{"word": word}``."""
    return _zip(f"def handler(event, context):\n    return {{'word': {word!r}}}\n")


def _make_role(ctx, iam, *policies: str) -> str:
    """An execution role of this check's own carrying the given AWS managed policies."""
    name = ctx.unique_name("sim2real-fn-role-")[:64]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for pol in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
        ctx.on_cleanup(_teardown(
            lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_fn(ctx, lam, name: str, role: str, code: dict) -> dict:
    """CreateFunction, retried only while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role,
                Code=code, Timeout=10, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _settle(lam, name)
    return made


def _settle(lam, name: str, qualifier: str | None = None) -> dict:
    """Poll until the function is Active with no update in progress; raise on Failed."""
    extra = {"Qualifier": qualifier} if qualifier else {}
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name, **extra)
        assert cfg.get("State") != "Failed", f"function entered Failed: {cfg.get('StateReason')!r}"
        assert cfg.get("LastUpdateStatus") != "Failed", (
            f"update failed: {cfg.get('LastUpdateStatusReason')!r}")
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        assert time.monotonic() < deadline, f"function not settled: {cfg.get('State')!r}"
        time.sleep(1)


def _error(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """CreateAlias refuses a FunctionName ARN qualified with a version and creates no alias; the
    same call naming the unqualified ARN then creates the alias on that version.
    """
    lam, iam, logs = ctx.client("lambda"), ctx.client("iam"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-alias-qarn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role = _make_role(ctx, iam, _BASIC)
    fn_arn = _create_fn(ctx, lam, fn, role, {"ZipFile": _handler("one")})["FunctionArn"]
    version = lam.publish_version(FunctionName=fn)["Version"]
    alias = "pinned"
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=alias),
                             "ResourceNotFoundException"))

    got = _error(lambda: lam.create_alias(
        FunctionName=f"{fn_arn}:{version}", Name=alias, FunctionVersion=version))
    assert got == ("InvalidParameterValueException",
                   "The derived qualifier from the function name does not match the specified qualifier."), (
        f"CreateAlias with a version-qualified ARN answered {got!r}")

    missing = _error(lambda: lam.get_alias(FunctionName=fn, Name=alias))
    assert missing == ("ResourceNotFoundException", f"Cannot find alias arn: {fn_arn}:{alias}"), (
        f"GetAlias after the refused create answered {missing!r}")
    listed = [a["Name"] for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn)
              for a in page["Aliases"]]
    assert listed == [], f"the refused create left aliases {listed!r}"

    made = lam.create_alias(FunctionName=fn_arn, Name=alias, FunctionVersion=version)
    assert made["AliasArn"] == f"{fn_arn}:{alias}", "the unqualified ARN made an alias of another ARN"
    assert lam.get_alias(FunctionName=fn, Name=alias)["FunctionVersion"] == version, (
        "the alias created through the unqualified ARN does not point at the published version")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
