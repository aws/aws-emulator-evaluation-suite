"""alias-repoint-to-overlong-version-rejected-and-alias-keeps-running-version-one."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-repoint-to-overlong-version-rejected-and-alias-keeps-running-version-one"
GROUP = "aliases"
SERVICES = ["lambda"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_ALIAS = "serving"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _package(marker: str) -> bytes:
    """A zip whose handler reports the marker baked into its code and the version it ran as."""
    source = (
        "def go(event, context):\n"
        f"    return {{'marker': {marker!r}, 'version': context.function_version}}\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entry.py", source)
    return buf.getvalue()


def _await_ready(lam, fn: str, budget_s: float = 120.0) -> None:
    """Poll until the function is Active and its last update Successful."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg["State"] == "Failed" or cfg.get("LastUpdateStatus") == "Failed":
            raise AssertionError(f"function failed to settle: {cfg.get('StateReason')!r}")
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus") == "Successful":
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"function not ready after {budget_s}s: {(cfg['State'], cfg.get('LastUpdateStatus'))!r}"
            )
        time.sleep(2)


def _run_alias(lam, fn: str) -> tuple[dict, str]:
    """Invoke the alias and return the handler's answer with the version Lambda reports it ran."""
    out = lam.invoke(FunctionName=fn, Qualifier=_ALIAS, Payload=b"{}")
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"invoking the alias answered {out['StatusCode']!r} with error {out.get('FunctionError')!r}"
    )
    return json.loads(out["Payload"].read()), out["ExecutedVersion"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An UpdateAlias whose FunctionVersion is 1025 characters is refused by the length rule and the
    alias keeps running version 1's code; repointing it to version 2 then runs version 2's code.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateAlias.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-behav-alvr-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-behav-alvr-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    wait = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.12", Handler="entry.go",
                                Role=role_arn, Code={"ZipFile": _package("first build")},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is refused until IAM has propagated it to Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _await_ready(lam, fn)
    one = lam.publish_version(FunctionName=fn)["Version"]

    lam.update_function_code(FunctionName=fn, ZipFile=_package("second build"))
    _await_ready(lam, fn)
    two = lam.publish_version(FunctionName=fn)["Version"]
    assert (one, two) == ("1", "2"), f"published versions were {(one, two)!r}, expected ('1', '2')"

    created = lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=one)
    answer, ran = _run_alias(lam, fn)
    assert (answer, ran) == ({"marker": "first build", "version": "1"}, "1"), (
        f"before any update the alias ran {answer!r} as version {ran!r}"
    )

    overlong = "2" + "0" * 1024
    got = _error(lambda: lam.update_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=overlong))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{overlong}' at 'functionVersion' failed to satisfy "
        "constraint: Member must have length less than or equal to 1024",
    ), f"a 1025-character FunctionVersion was answered {got[0]!r} with message {got[1][:160]!r}"

    kept = lam.get_alias(FunctionName=fn, Name=_ALIAS)
    assert (kept["FunctionVersion"], kept["RevisionId"]) == (one, created["RevisionId"]), (
        f"after the refusal the alias reads version {kept['FunctionVersion']!r}; "
        f"revision unchanged: {kept['RevisionId'] == created['RevisionId']}"
    )
    answer, ran = _run_alias(lam, fn)
    assert (answer, ran) == ({"marker": "first build", "version": "1"}, "1"), (
        f"after the refused update the alias ran {answer!r} as version {ran!r}"
    )

    moved = lam.update_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=two)
    assert moved["FunctionVersion"] == two, f"UpdateAlias answered version {moved['FunctionVersion']!r}"
    deadline = time.monotonic() + 60
    while True:
        answer, ran = _run_alias(lam, fn)
        if ran == two or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (answer, ran) == ({"marker": "second build", "version": "2"}, "2"), (
        f"after repointing to version 2 the alias ran {answer!r} as version {ran!r}"
    )

    lam.delete_alias(FunctionName=fn, Name=_ALIAS)
    gone = _error(lambda: lam.get_alias(FunctionName=fn, Name=_ALIAS))
    alias_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{_ALIAS}"
    assert gone == ("ResourceNotFoundException", f"Cannot find alias arn: {alias_arn}"), (
        f"a deleted alias read back as {gone[0]!r} with message shaped {len(gone[1])} chars"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
