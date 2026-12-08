"""create-alias-by-unqualified-or-partial-function-arn-invokes-its-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-by-unqualified-or-partial-function-arn-invokes-its-version"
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


def _call(lam, name: str, qualifier: str | None = None) -> dict:
    """A synchronous invoke; asserts it ran without a function error and returns its JSON."""
    extra = {"Qualifier": qualifier} if qualifier else {}
    resp = lam.invoke(FunctionName=name, Payload=b"{}", **extra)
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of {qualifier or '$LATEST'} returned {resp['StatusCode']!r}: {body[:300]!r}")
    return json.loads(body)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "plane:control", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """CreateAlias accepts the function's unqualified full ARN and its partial ARN as FunctionName;
    each alias reads back on the function and invokes the published version it names, not $LATEST.
    """
    lam, iam, logs = ctx.client("lambda"), ctx.client("iam"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-alias-arn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role = _make_role(ctx, iam, _BASIC)
    fn_arn = _create_fn(ctx, lam, fn, role, {"ZipFile": _handler("published")})["FunctionArn"]
    assert fn_arn == f"arn:{fn_arn.split(':')[1]}:lambda:{ctx.region}:{ctx.account}:function:{fn}", (
        f"CreateFunction returned a FunctionArn of unexpected shape for {fn!r}")

    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first PublishVersion returned version {version!r}"
    lam.update_function_code(FunctionName=fn, ZipFile=_handler("latest"))
    _settle(lam, fn)

    forms = {"full": fn_arn, "partial": f"{ctx.account}:function:{fn}"}
    for form, ident in forms.items():
        alias = f"by-{form}-arn"
        made = lam.create_alias(FunctionName=ident, Name=alias, FunctionVersion=version)
        ctx.on_cleanup(_teardown(lambda a=alias: lam.delete_alias(FunctionName=fn, Name=a),
                                 "ResourceNotFoundException"))
        assert made["AliasArn"] == f"{fn_arn}:{alias}", (
            f"the {form} ARN form produced AliasArn ending {made['AliasArn'].rsplit(':', 1)[-1]!r}")
        assert made["FunctionVersion"] == version, f"alias points at {made['FunctionVersion']!r}"
        read = lam.get_alias(FunctionName=fn, Name=alias)
        assert read["FunctionVersion"] == version, (
            f"GetAlias by function name sees version {read['FunctionVersion']!r} for {alias!r}")
        assert _call(lam, fn, alias) == {"word": "published"}, (
            f"the alias made through the {form} ARN did not run version {version}")

    names = sorted(a["Name"] for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn)
                   for a in page["Aliases"])
    assert names == ["by-full-arn", "by-partial-arn"], f"ListAliases returned {names!r}"
    assert _call(lam, fn) == {"word": "latest"}, "the unqualified function no longer runs $LATEST"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
