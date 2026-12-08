"""update-function-code-twenty-mib-zip-runs-and-publishes-its-own-sha256."""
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

CHECK = "update-function-code-twenty-mib-zip-runs-and-publishes-its-own-sha256"
GROUP = "code-size"
SERVICES = ["lambda"]

_BLOB_BYTES = 20 * 1024 * 1024
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_FIRST = """\
def handler(event, context):
    return {"code": "first"}
"""

_SECOND = """\
import hashlib


def handler(event, context):
    digest = hashlib.sha256()
    size = 0
    with open("blob.bin", "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return {"code": "second", "blob_bytes": size, "blob_sha256": digest.hexdigest()}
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


def _zip(files: dict[str, tuple[bytes, int]]) -> bytes:
    """A zip archive of ``{name: (content, compression)}``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, (content, method) in files.items():
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = method
            info.external_attr = 0o644 << 16
            zf.writestr(info, content)
    return buf.getvalue()


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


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
                Code={"ZipFile": code}, MemorySize=512, Timeout=60,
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


def _invoke(lam, fn: str, qualifier: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Qualifier=qualifier, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of {qualifier!r} returned {resp['StatusCode']!r} "
        f"{resp.get('FunctionError')!r}: {body!r}"
    )
    return body


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A directly uploaded 20 MiB zip replaces the code: CodeSize and CodeSha256 describe that exact
    archive, PublishVersion given that CodeSha256 publishes it as version 1, and that version's
    handler reads its member whole.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda", config=Config(read_timeout=300, connect_timeout=60))
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    budget = max(60.0, min(240.0, (ctx.time_left() or 300.0) - 90.0))

    role = ctx.unique_name("sim2real-codesize-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-codesize-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    first = _zip({"index.py": (_FIRST.encode(), zipfile.ZIP_DEFLATED)})
    _create_function(lam, fn, role_arn, first)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    created = _settled(lam, fn, budget)
    assert created["CodeSha256"] == _sha256_b64(first), (
        f"the created function reports CodeSha256 {created['CodeSha256']!r}, "
        f"not the uploaded archive's {_sha256_b64(first)!r}"
    )

    # A fixed seed keeps the member incompressible and identical on every run.
    blob = random.Random(CHECK).randbytes(_BLOB_BYTES)
    second = _zip({
        "index.py": (_SECOND.encode(), zipfile.ZIP_DEFLATED),
        "blob.bin": (blob, zipfile.ZIP_STORED),
    })
    want_sha = _sha256_b64(second)
    assert len(second) > _BLOB_BYTES, f"the archive is only {len(second)} bytes"

    updated = lam.update_function_code(FunctionName=fn, ZipFile=second)
    assert updated["CodeSize"] == len(second), (
        f"UpdateFunctionCode reported CodeSize {updated['CodeSize']!r}, "
        f"the archive is {len(second)} bytes"
    )
    assert updated["CodeSha256"] == want_sha, (
        f"UpdateFunctionCode reported CodeSha256 {updated['CodeSha256']!r}, expected {want_sha!r}"
    )
    assert updated["LastUpdateStatus"] in ("InProgress", "Successful"), (
        f"UpdateFunctionCode answered LastUpdateStatus {updated['LastUpdateStatus']!r}"
    )

    settled = _settled(lam, fn, budget)
    assert (settled["CodeSize"], settled["CodeSha256"]) == (len(second), want_sha), (
        f"after the update settled the function reports CodeSize {settled['CodeSize']!r} and "
        f"CodeSha256 {settled['CodeSha256']!r}; expected {len(second)} and {want_sha!r}"
    )

    version = lam.publish_version(FunctionName=fn, CodeSha256=want_sha)
    assert (version["Version"], version["CodeSha256"], version["CodeSize"]) == (
        "1", want_sha, len(second)
    ), (
        f"PublishVersion returned Version {version['Version']!r}, CodeSha256 "
        f"{version['CodeSha256']!r}, CodeSize {version['CodeSize']!r}; expected '1', "
        f"{want_sha!r}, {len(second)}"
    )
    partition = role_arn.split(":")[1]
    want_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}:1"
    assert version["FunctionArn"] == want_arn, (
        f"PublishVersion returned a FunctionArn with {version['FunctionArn'].count(':')} colons "
        f"that is not this function's version 1 ARN"
    )

    pinned = lam.get_function(FunctionName=fn, Qualifier="1")["Configuration"]
    assert (pinned["CodeSha256"], pinned["CodeSize"]) == (want_sha, len(second)), (
        f"version 1 reads back CodeSha256 {pinned['CodeSha256']!r}, CodeSize {pinned['CodeSize']!r}"
    )

    want_body = {"code": "second", "blob_bytes": _BLOB_BYTES,
                 "blob_sha256": hashlib.sha256(blob).hexdigest()}
    ran = _invoke(lam, fn, "1")
    assert ran == want_body, f"version 1 answered {ran!r}, expected {want_body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
