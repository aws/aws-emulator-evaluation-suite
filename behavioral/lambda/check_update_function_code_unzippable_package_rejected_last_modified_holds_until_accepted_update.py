"""update-function-code-unzippable-package-rejected-last-modified-holds-until-accepted-update."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-unzippable-package-rejected-last-modified-holds-until-accepted-update"
GROUP = "function-code"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {{'build': {build!r}}}\n"
_UNZIPPABLE = b"this payload is plain text and not a zip archive"


def _package(build: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE.format(build=build))
    return buf.getvalue()


def _sha(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha256(blob).digest()).decode()


def _stamp(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an acceptance raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted, answering {sorted(result)!r}")


def _settled(lam, fn: str) -> dict:
    """The configuration once the latest update has finished, polled for at most 90 s."""
    deadline = time.monotonic() + 90
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") == "Successful":
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(
                f"function never settled: State={cfg.get('State')!r} "
                f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}"
            )
        time.sleep(2)


def _build_of(lam, fn: str) -> str:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body[:200]!r}"
    )
    return json.loads(body)["build"]


@tags("axis:rejection", "cap:c3","concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A code update refused as unzippable leaves LastModified and CodeSha256 where they were; the
    accepted update that follows moves LastModified forward to the value every later read reports.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-ufc-lm-")
    role = ctx.unique_name("sim2real-ufc-lm-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    first = _package("first")
    created = None
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": first}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role takes a few seconds to become assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert created["CodeSha256"] == _sha(first), (
        f"CodeSha256 {created['CodeSha256']!r} is not the digest of the uploaded package"
    )

    base = _settled(lam, fn)
    base_modified = base["LastModified"]
    assert _build_of(lam, fn) == "first", "the created code did not run"
    after_invoke = lam.get_function_configuration(FunctionName=fn)
    assert after_invoke["LastModified"] == base_modified, (
        f"an invoke moved LastModified from {base_modified!r} to {after_invoke['LastModified']!r}"
    )

    code, message = _refusal(lambda: lam.update_function_code(FunctionName=fn, ZipFile=_UNZIPPABLE))
    assert (code, message) == (
        "InvalidParameterValueException",
        "Could not unzip uploaded file. Please check your file, then try to upload again.",
    ), f"an unzippable package was refused with {code!r}: {message!r}"

    held = lam.get_function_configuration(FunctionName=fn)
    assert (held["LastModified"], held["CodeSha256"]) == (base_modified, base["CodeSha256"]), (
        f"the refused update changed the function: LastModified {base_modified!r} -> "
        f"{held['LastModified']!r}, CodeSha256 {base['CodeSha256']!r} -> {held['CodeSha256']!r}"
    )
    assert _build_of(lam, fn) == "first", "the refused update replaced the running code"

    second = _package("second")
    before = datetime.now(timezone.utc)
    updated = lam.update_function_code(FunctionName=fn, ZipFile=second)
    after = datetime.now(timezone.utc)
    assert updated["CodeSha256"] == _sha(second), (
        f"UpdateFunctionCode answered CodeSha256 {updated['CodeSha256']!r}, not the new digest"
    )
    moved = _stamp(updated["LastModified"])
    assert moved > _stamp(base_modified), (
        f"LastModified {updated['LastModified']!r} is not later than {base_modified!r}"
    )
    slack = timedelta(minutes=5)
    assert before - slack <= moved <= after + slack, (
        f"LastModified {updated['LastModified']!r} is not near the update's wall clock "
        f"{before.isoformat()} .. {after.isoformat()}"
    )

    final = _settled(lam, fn)
    assert final["LastModified"] == updated["LastModified"], (
        f"GetFunctionConfiguration reports LastModified {final['LastModified']!r}, "
        f"the update answered {updated['LastModified']!r}"
    )
    via_get = lam.get_function(FunctionName=fn)["Configuration"]
    assert (via_get["LastModified"], via_get["CodeSha256"]) == (updated["LastModified"], _sha(second)), (
        f"GetFunction reports {via_get['LastModified']!r} / {via_get['CodeSha256']!r}"
    )
    assert _build_of(lam, fn) == "second", "the accepted update did not replace the running code"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
