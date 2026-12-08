"""create-function-twenty-mib-zipfile-runs-with-matching-code-size."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import random
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-twenty-mib-zipfile-runs-with-matching-code-size"
GROUP = "code_package_size"
SERVICES = ["lambda"]

_PAYLOAD_BYTES = 20 * 1024 * 1024
_PAYLOAD_MEMBER = "payload.bin"
_HANDLER_SOURCE = """\
import hashlib
import os


def handler(event, context):
    path = os.path.join(os.environ["LAMBDA_TASK_ROOT"], "payload.bin")
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return {"size": os.path.getsize(path), "sha256": digest.hexdigest()}
"""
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


def _package(payload: bytes) -> bytes:
    """A zip of the handler (deflated) and ``payload`` stored as is, so the zip stays large."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _HANDLER_SOURCE, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr(_PAYLOAD_MEMBER, payload, compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    """A role Lambda may assume, with no permissions attached; the handler calls nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-zip20-role-")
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


def _poll_active(lam, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active" and cfg["LastUpdateStatus"] == "Successful":
            return cfg
        if cfg["State"] == "Failed":
            raise AssertionError(f"function entered Failed: {cfg.get('StateReasonCode')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"function not Active within {budget_s}s: state {cfg['State']!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A 20 MiB zip uploaded in the CreateFunction request deploys: CodeSize is the zip's length,
    CodeSha256 its base64 SHA-256, and the handler reads back every byte of the stored member.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    payload = random.Random(20).randbytes(_PAYLOAD_BYTES)
    package = _package(payload)
    want_sha = base64.b64encode(hashlib.sha256(package).digest()).decode()
    assert len(package) > _PAYLOAD_BYTES, f"package is {len(package)} bytes, under the payload size"

    role_arn = _execution_role(ctx)
    name = ctx.unique_name("sim2real-zip20-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    created = _create_when_role_assumable(
        lam,
        FunctionName=name,
        Runtime="python3.12",
        Handler="app.handler",
        Role=role_arn,
        Code={"ZipFile": package},
        MemorySize=256,
        Timeout=60,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    want_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
    assert created["FunctionArn"] == want_arn, (
        f"CreateFunction returned FunctionArn {created['FunctionArn']!r}, expected {want_arn!r}"
    )
    assert created["CodeSize"] == len(package), (
        f"CreateFunction reported CodeSize {created['CodeSize']!r}, the zip is {len(package)} bytes"
    )
    assert created["CodeSha256"] == want_sha, (
        f"CreateFunction reported CodeSha256 {created['CodeSha256']!r}, expected {want_sha!r}"
    )

    cfg = _poll_active(lam, name, min(120.0, ctx.time_left() - 60))
    assert cfg["CodeSize"] == len(package), (
        f"GetFunctionConfiguration CodeSize {cfg['CodeSize']!r}, expected {len(package)}"
    )

    out = lam.invoke(FunctionName=name, Payload=b"{}")
    assert out["StatusCode"] == 200, f"Invoke StatusCode {out['StatusCode']!r}, expected 200"
    assert "FunctionError" not in out, f"handler raised: {out.get('FunctionError')!r}"
    body = json.loads(out["Payload"].read())
    want_body = {"size": _PAYLOAD_BYTES, "sha256": hashlib.sha256(payload).hexdigest()}
    assert body == want_body, f"handler read back {body!r}, expected {want_body!r}"

    got = lam.get_function(FunctionName=name)["Configuration"]
    assert (got["CodeSize"], got["CodeSha256"]) == (len(package), want_sha), (
        f"GetFunction reported ({got['CodeSize']!r}, {got['CodeSha256']!r}), "
        f"expected ({len(package)}, {want_sha!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
