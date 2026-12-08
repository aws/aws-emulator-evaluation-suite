"""update-function-code-zip-over-the-direct-upload-request-ceiling-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import random
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-zip-over-the-direct-upload-request-ceiling-rejected"
GROUP = "code-size"
SERVICES = ["lambda"]

# 54 MiB raw is over the documented 50 MB zipped direct upload, about 75 MB once base64-encoded.
_OVERSIZE_BYTES = 54 * 1024 * 1024
_CONTROL_BYTES = 1024 * 1024
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_HANDLER = """\
import os


def handler(event, context):
    return {{"release": "{release}", "pad_bytes": os.path.getsize("pad.bin")}}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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


def _package(release: str, pad_bytes: int) -> bytes:
    """A zip holding the handler for ``release`` and a stored, incompressible ``pad.bin``."""
    pad = random.Random(f"{CHECK}:{release}").randbytes(pad_bytes)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content, method in (
            ("index.py", _HANDLER.format(release=release).encode(), zipfile.ZIP_DEFLATED),
            ("pad.bin", pad, zipfile.ZIP_STORED),
        ):
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = method
            info.external_attr = 0o644 << 16
            zf.writestr(info, content)
    return buf.getvalue()


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _refusal(call) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the ClientError ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"the oversized update was accepted: CodeSize {result.get('CodeSize')!r}")


def _settled(lam, fn: str, budget_s: float) -> dict:
    """Poll until the function is Active with its last update Successful; raise on Failed."""
    deadline = time.monotonic() + budget_s
    while True:
        conf = lam.get_function_configuration(FunctionName=fn)
        state, update = conf.get("State"), conf.get("LastUpdateStatus")
        assert state != "Failed" and update != "Failed", (
            f"function reached State={state!r} LastUpdateStatus={update!r}: "
            f"{conf.get('StateReason')!r} {conf.get('LastUpdateStatusReason')!r}"
        )
        if state == "Active" and update == "Successful":
            return conf
        assert time.monotonic() < deadline, (
            f"function not settled after {budget_s}s: State={state!r} LastUpdateStatus={update!r}"
        )
        time.sleep(2)


def _create_function(lam, fn: str, role_arn: str, code: bytes) -> None:
    """CreateFunction, retried with backoff only while the new role cannot be assumed yet."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": code}, MemorySize=256, Timeout=30,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _invoke(lam, fn: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke returned {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body!r}"
    )
    return body


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An UpdateFunctionCode zip past the direct-upload request ceiling is refused with 413, the
    function keeps its previous code and hash, and a legal-size update then replaces it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/troubleshooting-deployment.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    # One attempt and a long read timeout: the refused upload is sent exactly once.
    uploader = ctx.client("lambda", config=Config(
        read_timeout=300, connect_timeout=60, retries={"mode": "standard", "total_max_attempts": 1}))
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    budget = max(60.0, min(240.0, (ctx.time_left() or 300.0) - 90.0))

    role = ctx.unique_name("sim2real-codecap-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-codecap-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    original = _package("original", _CONTROL_BYTES)
    _create_function(lam, fn, role_arn, original)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    before = _settled(lam, fn, budget)
    assert (before["CodeSize"], before["CodeSha256"]) == (len(original), _sha256_b64(original)), (
        f"the new function reports CodeSize {before['CodeSize']!r} and CodeSha256 "
        f"{before['CodeSha256']!r}, not its {len(original)}-byte archive"
    )

    oversized = _package("oversized", _OVERSIZE_BYTES)
    got = _refusal(lambda: uploader.update_function_code(FunctionName=fn, ZipFile=oversized))
    want = ("RequestEntityTooLargeException",
            "Request must be smaller than 70167211 bytes for the UpdateFunctionCode operation", 413)
    assert got == want, f"a {len(oversized)}-byte zip was answered {got!r}, expected {want!r}"

    kept = _settled(lam, fn, budget)
    assert (kept["CodeSize"], kept["CodeSha256"], kept["RevisionId"]) == (
        before["CodeSize"], before["CodeSha256"], before["RevisionId"]
    ), (
        f"after the refusal the function reports CodeSize {kept['CodeSize']!r}, CodeSha256 "
        f"{kept['CodeSha256']!r}; the refused update must leave the previous code in place"
    )
    still = _invoke(lam, fn)
    assert still == {"release": "original", "pad_bytes": _CONTROL_BYTES}, (
        f"after the refusal the function answered {still!r}, expected the original release"
    )

    replacement = _package("replacement", _CONTROL_BYTES)
    accepted = lam.update_function_code(FunctionName=fn, ZipFile=replacement)
    assert accepted["CodeSha256"] == _sha256_b64(replacement), (
        f"the legal update reported CodeSha256 {accepted['CodeSha256']!r}, "
        f"expected {_sha256_b64(replacement)!r}"
    )
    after = _settled(lam, fn, budget)
    assert (after["CodeSize"], after["CodeSha256"]) == (
        len(replacement), _sha256_b64(replacement)
    ), (
        f"after the legal update the function reports CodeSize {after['CodeSize']!r} and "
        f"CodeSha256 {after['CodeSha256']!r}, not the {len(replacement)}-byte replacement"
    )
    ran = _invoke(lam, fn)
    assert ran == {"release": "replacement", "pad_bytes": _CONTROL_BYTES}, (
        f"after the legal update the function answered {ran!r}, expected the replacement release"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
