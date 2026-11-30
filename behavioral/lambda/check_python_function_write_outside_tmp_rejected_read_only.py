"""python-function-write-outside-tmp-rejected-read-only."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python-function-write-outside-tmp-rejected-read-only"
GROUP = "compute"
SERVICES = ["lambda"]

_RUNTIME = "python3.13"
_BASIC_EXEC = "arn:{partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

_HANDLER = """\
import os


def _write(path, body):
    try:
        with open(path, "w") as fh:
            fh.write(body)
    except OSError as exc:
        return {"errno": exc.errno, "strerror": exc.strerror, "filename": exc.filename}
    return {"written": True}


def handler(event, context):
    os.makedirs(event["mkdir"], exist_ok=True)
    out = {}
    for path in event["paths"]:
        out[path] = _write(path, event["body"])
    try:
        with os.scandir(event["listed"]) as it:
            names = sorted((e.name, e.is_file(), e.is_junction()) for e in it)
    except Exception as exc:
        return {"error": type(exc).__name__, "message": str(exc)}
    return {"writes": out, "listed": [list(n) for n in names],
            "exists": {p: os.path.exists(p) for p in event["paths"]}}
"""


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A python3.13 handler's write to /var/task fails with errno 30 "Read-only file system" and
    leaves no file, while the same write under /tmp succeeds and os.scandir lists it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-ephemeral-storage.html
    """
    stem = ctx.unique_name("sim2real-rofs-")
    allowed_dir = f"/tmp/{stem}"
    allowed = f"{allowed_dir}/note.txt"
    refused = f"/var/task/{stem}.txt"
    role_arn = _execution_role(ctx)
    fn = _function(ctx, role_arn)

    out = _invoke(ctx, fn, {"paths": [allowed, refused], "body": "kept",
                            "listed": allowed_dir, "mkdir": allowed_dir})
    assert "error" not in out, f"listing {allowed_dir} failed in the function: {out!r}"
    writes = out.get("writes", {})
    assert writes.get(allowed) == {"written": True}, (
        f"positive control: writing {allowed} answered {writes.get(allowed)!r}")
    assert out.get("listed") == [["note.txt", True, False]], (
        f"os.scandir of {allowed_dir} listed {out.get('listed')!r}")
    want = {"errno": 30, "strerror": "Read-only file system", "filename": refused}
    assert writes.get(refused) == want, (
        f"writing {refused} answered {writes.get(refused)!r}, expected {want!r}")
    assert out.get("exists", {}).get(refused) is False, (
        f"{refused} exists after the refused write: {out.get('exists')!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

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
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _execution_role(ctx) -> str:
    """A role Lambda may assume, holding only the managed basic execution policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rofs-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = _BASIC_EXEC.format(partition=arn.split(":")[1])
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _zip(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", code)
    return buf.getvalue()


def _function(ctx, role_arn: str) -> str:
    """The handler as a function, created through the role-propagation window and Active."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-rofs-fn-")
    # Registered before the create, so LIFO runs it after the function's own delete.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=256,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A fresh role is not assumable until IAM propagates; no API reports when it is.
            if "cannot be assumed" not in str(exc) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 180
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf.get("State") in ("Active", "Failed"):
            break
        assert time.monotonic() < deadline, f"function stayed {conf.get('State')!r} for 180s"
        time.sleep(1)
    assert conf["State"] == "Active", (
        f"function ended {conf['State']!r}: {conf.get('StateReason')!r}")
    return name


def _invoke(ctx, fn: str, event: dict) -> dict:
    """The payload of one synchronous invoke that must not report a FunctionError."""
    lam = ctx.client("lambda", config=Config(read_timeout=60, retries={"max_attempts": 0}))
    resp = lam.invoke(FunctionName=fn, InvocationType="RequestResponse",
                      Payload=json.dumps(event).encode())
    raw = resp["Payload"].read()
    out = json.loads(raw) if raw else {}
    assert resp.get("FunctionError") is None, (
        f"the function raised: {resp.get('FunctionError')!r} {out!r}")
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
