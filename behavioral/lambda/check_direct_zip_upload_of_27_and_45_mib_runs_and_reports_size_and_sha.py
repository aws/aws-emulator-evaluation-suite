"""direct-zip-upload-of-27-and-45-mib-runs-and-reports-size-and-sha."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "direct-zip-upload-of-27-and-45-mib-runs-and-reports-size-and-sha"
GROUP = "deployment-packages"
SERVICES = ["lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_MIB = 1024 * 1024

# The handler hashes the padding file it was deployed with, so only the uploaded bytes can match.
_SOURCE = '''import hashlib


def handler(event, context):
    digest = hashlib.sha256()
    size = 0
    with open("filler.bin", "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return {"echo": event.get("echo"), "filler_sha256": digest.hexdigest(), "filler_size": size}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_groups(logs, names: list[str], *, reads: int = 6, interval_s: float = 5.0,
                     budget_s: float = 300.0) -> None:
    """Delete the log groups in ``names`` until ``reads`` consecutive reads find all absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        present = [
            name for name in names
            if any(g["logGroupName"] == name
                   for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"])
        ]
        if present:
            absent = 0
            for name in present:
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
                    f"log groups {present} still present after {budget_s}s of deletes; "
                    f"{absent} clean reads"
                )
            time.sleep(interval_s)


def _budget(ctx, want_s: float, floor_s: float = 20.0) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(floor_s, min(want_s, left - 60.0))


def _filler(label: str, size: int) -> bytes:
    """Deterministic bytes that deflate cannot shrink."""
    return hashlib.shake_256(label.encode()).digest(size)


def _package(filler: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _SOURCE, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("filler.bin", filler, compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def _exec_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-bigzip-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(name), arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    iam.attach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"
    ))
    return arn


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _wait_active(ctx, lam, name: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 240.0)
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active":
            return cfg
        if cfg.get("State") == "Failed":
            raise AssertionError(f"function went to Failed: {cfg.get('StateReasonCode')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"function never reached Active; last State {cfg.get('State')!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """Zip packages of about 27 MiB and 45 MiB uploaded inline as Code.ZipFile become Active
    functions whose CodeSize and CodeSha256 match the uploaded bytes and whose handler reads
    back the exact packaged file.
    """
    # A large inline body needs longer than the default read timeout to be accepted.
    lam = ctx.client("lambda", config=Config(read_timeout=600, connect_timeout=60))
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _exec_role(ctx, iam)
    # One reap for both functions, registered first so it runs after both are deleted.
    log_groups: list[str] = []
    ctx.on_cleanup(lambda: _reap_log_groups(logs, log_groups))

    for mib in (27, 45):
        filler = _filler(f"filler-{mib}", mib * _MIB)
        package = _package(filler)
        assert mib * _MIB < len(package) < (mib + 1) * _MIB, (
            f"the {mib} MiB package is {len(package)} bytes"
        )
        sha_b64 = base64.b64encode(hashlib.sha256(package).digest()).decode()
        fn = ctx.unique_name(f"sim2real-bigzip{mib}-")

        log_groups.append(f"/aws/lambda/{fn}")
        created = _create_function(
            lam, FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="app.handler",
            Code={"ZipFile": package}, Timeout=30, MemorySize=256, Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(lambda n=fn: lam.delete_function(FunctionName=n),
                                 "ResourceNotFoundException"))
        status = created["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 201, f"CreateFunction of the {mib} MiB package answered HTTP {status}"
        assert re.fullmatch(r"arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:" + re.escape(fn),
                            created["FunctionArn"]), (
            f"CreateFunction returned an ARN of unexpected shape: {created['FunctionArn']!r}"
        )
        assert created["State"] in ("Pending", "Active"), (
            f"CreateFunction reported State {created['State']!r}"
        )
        _wait_active(ctx, lam, fn)

        cfg = lam.get_function(FunctionName=fn)["Configuration"]
        assert cfg["CodeSize"] == len(package), (
            f"{mib} MiB: GetFunction CodeSize {cfg['CodeSize']!r}, uploaded {len(package)} bytes"
        )
        assert cfg["CodeSha256"] == sha_b64, (
            f"{mib} MiB: GetFunction CodeSha256 {cfg['CodeSha256']!r}, expected {sha_b64!r}"
        )

        echo = ctx.unique_name("e")
        out = lam.invoke(FunctionName=fn, Payload=json.dumps({"echo": echo}).encode())
        payload = out["Payload"].read()
        assert out["StatusCode"] == 200, f"{mib} MiB: Invoke StatusCode {out['StatusCode']!r}"
        assert "FunctionError" not in out, (
            f"{mib} MiB: handler failed ({out.get('FunctionError')!r}): {payload[:300]!r}"
        )
        result = json.loads(payload)
        assert result == {
            "echo": echo,
            "filler_sha256": hashlib.sha256(filler).hexdigest(),
            "filler_size": len(filler),
        }, f"{mib} MiB: handler returned {result!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
