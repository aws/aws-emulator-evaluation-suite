"""zipfile-just-over-fifty-mib-rejected-on-create-and-update."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import random
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "zipfile-just-over-fifty-mib-rejected-on-create-and-update"
GROUP = "code_package_size"
SERVICES = ["lambda"]

_FIFTY_MIB = 50 * 1024 * 1024
_OVERSIZE_PAYLOAD = _FIFTY_MIB + 4096
_UNDER_PAYLOAD = 50_000_000
_HANDLER_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_ASSUME_REFUSED = "The role defined for the function cannot be assumed by Lambda."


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


def _refusal(fn) -> tuple:
    """``(status, code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _package(filler_bytes: int, seed: int) -> bytes:
    """The handler plus ``filler_bytes`` of seeded random bytes stored uncompressed."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _HANDLER_SOURCE, compress_type=zipfile.ZIP_DEFLATED)
        if filler_bytes:
            filler = random.Random(seed).randbytes(filler_bytes)
            zf.writestr("filler.bin", filler, compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def _sha(package: bytes) -> str:
    return base64.b64encode(hashlib.sha256(package).digest()).decode()


def _execution_role(ctx) -> str:
    """A role Lambda may assume, with no permissions attached; the handler calls nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-zipcap-role-")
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_when_role_assumable(lam, **kwargs) -> dict:
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != _ASSUME_REFUSED:
                raise
            if attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 8.0)
    raise AssertionError("unreachable")


def _settle_budget(ctx, share: float) -> float:
    """``share`` of the time the check has left, at most 120 s and at least 1 s."""
    left = ctx.time_left()
    return 120.0 if left is None else min(120.0, max(left * share, 1.0))


def _poll_settled(lam, name: str, budget_s: float) -> dict:
    """The configuration once the function is Active and its last update Successful."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        # LastUpdateStatus is absent until the first deployment settles.
        update = cfg.get("LastUpdateStatus")
        if cfg["State"] == "Active" and update == "Successful":
            return cfg
        if "Failed" in (cfg["State"], update):
            raise AssertionError(f"function failed: {cfg['State']!r}/{update!r}")
        if time.monotonic() > deadline:
            raise AssertionError(
                f"function not settled within {budget_s}s: {cfg['State']!r}/{update!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ZipFile just over 50 MiB is refused with 413 on CreateFunction and UpdateFunctionCode,
    leaving no function and the existing code untouched, while a 50 MB zip is accepted.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    oversize = _package(_OVERSIZE_PAYLOAD, seed=51)
    assert len(oversize) > _FIFTY_MIB, f"oversize zip is {len(oversize)} bytes, not over 50 MiB"
    small = _package(0, seed=0)
    under = _package(_UNDER_PAYLOAD, seed=50)
    assert len(under) < _FIFTY_MIB, f"control zip is {len(under)} bytes, not under 50 MiB"

    role_arn = _execution_role(ctx)
    name = ctx.unique_name("sim2real-zipcap-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    _create_when_role_assumable(
        lam, FunctionName=name, Runtime="python3.12", Handler="app.handler",
        Role=role_arn, Code={"ZipFile": small}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    before = _poll_settled(lam, name, _settle_budget(ctx, 0.5))
    assert before["CodeSha256"] == _sha(small), (
        f"deployed CodeSha256 {before['CodeSha256']!r}, expected {_sha(small)!r}"
    )

    refused_name = ctx.unique_name("sim2real-zipcap-big-")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=refused_name),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: lam.create_function(
        FunctionName=refused_name, Runtime="python3.12", Handler="app.handler",
        Role=role_arn, Code={"ZipFile": oversize}, Tags={"sim2real": CHECK},
    ))
    want = (413, "RequestEntityTooLargeException",
            f"Zipped size must be smaller than {_FIFTY_MIB} bytes")
    assert got == want, f"oversized CreateFunction answered {got!r}, expected {want!r}"
    status, code, message = _refusal(lambda: lam.get_function(FunctionName=refused_name))
    assert (status, code) == (404, "ResourceNotFoundException"), (
        f"refused function read back ({status!r}, {code!r}), "
        f"expected (404, 'ResourceNotFoundException')"
    )
    absent_shape = (r"Function not found: arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:"
                    + re.escape(refused_name))
    assert re.fullmatch(absent_shape, message), (
        f"not-found message {message!r} does not match {absent_shape!r}"
    )

    got = _refusal(lambda: lam.update_function_code(FunctionName=name, ZipFile=oversize))
    want = (413, "RequestEntityTooLargeException",
            f"Zipped size must be smaller than {_FIFTY_MIB} bytes")
    assert got == want, f"oversized UpdateFunctionCode answered {got!r}, expected {want!r}"
    after = lam.get_function_configuration(FunctionName=name)
    assert (after["CodeSha256"], after["CodeSize"]) == (_sha(small), len(small)), (
        f"code after the refused update is ({after['CodeSha256']!r}, {after['CodeSize']!r}), "
        f"expected the original ({_sha(small)!r}, {len(small)})"
    )

    updated = lam.update_function_code(FunctionName=name, ZipFile=under)
    assert (updated["CodeSha256"], updated["CodeSize"]) == (_sha(under), len(under)), (
        f"50 MB UpdateFunctionCode reported ({updated['CodeSha256']!r}, {updated['CodeSize']!r}), "
        f"expected ({_sha(under)!r}, {len(under)})"
    )
    settled = _poll_settled(lam, name, _settle_budget(ctx, 0.8))
    assert (settled["CodeSha256"], settled["CodeSize"]) == (_sha(under), len(under)), (
        f"settled code is ({settled['CodeSha256']!r}, {settled['CodeSize']!r}), "
        f"expected ({_sha(under)!r}, {len(under)})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
