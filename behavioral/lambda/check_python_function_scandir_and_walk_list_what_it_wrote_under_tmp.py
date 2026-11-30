"""python-function-scandir-and-walk-list-what-it-wrote-under-tmp."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python-function-scandir-and-walk-list-what-it-wrote-under-tmp"
GROUP = "compute"
SERVICES = ["lambda"]

_RUNTIME = "python3.13"
_BASIC_EXEC = "arn:{partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

_HANDLER = """\
import os


def handler(event, context):
    root = os.path.join("/tmp", event["dir"])
    for rel, body in event["files"].items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(body)
    try:
        with os.scandir(root) as it:
            entries = [{
                "name": e.name,
                "is_file": e.is_file(),
                "is_dir": e.is_dir(),
                "is_symlink": e.is_symlink(),
                "is_junction": e.is_junction(),
                "size": e.stat().st_size if e.is_file() else None,
            } for e in it]
        walk = [[os.path.relpath(d, root), sorted(dirs), sorted(files)]
                for d, dirs, files in os.walk(root)]
    except Exception as exc:
        return {"error": type(exc).__name__, "message": str(exc)}
    return {"entries": sorted(entries, key=lambda e: e["name"]), "walk": sorted(walk)}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A python3.13 handler's os.scandir of a /tmp directory it wrote reports each entry's name, kind
    and size with is_junction() False, and os.walk yields exactly the tree it wrote.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-ephemeral-storage.html
    """
    files = {
        "alpha.txt": "first file",
        "beta.json": json.dumps({"k": ctx.unique_name("v-")}),
        "nested/gamma.txt": "x" * 513,
        "nested/deeper/delta.txt": "",
    }
    directory = ctx.unique_name("sim2real-scan-")
    role_arn = _execution_role(ctx)
    fn = _function(ctx, role_arn)

    out = _invoke(ctx, fn, {"dir": directory, "files": files})
    assert "error" not in out, f"listing /tmp/{directory} failed in the function: {out!r}"

    want_entries = sorted([
        {"name": "alpha.txt", "is_file": True, "is_dir": False, "is_symlink": False,
         "is_junction": False, "size": len(files["alpha.txt"].encode())},
        {"name": "beta.json", "is_file": True, "is_dir": False, "is_symlink": False,
         "is_junction": False, "size": len(files["beta.json"].encode())},
        {"name": "nested", "is_file": False, "is_dir": True, "is_symlink": False,
         "is_junction": False, "size": None},
    ], key=lambda e: e["name"])
    assert out.get("entries") == want_entries, (
        f"os.scandir reported {out.get('entries')!r}, expected {want_entries!r}")

    want_walk = sorted([
        [".", ["nested"], ["alpha.txt", "beta.json"]],
        ["nested", ["deeper"], ["gamma.txt"]],
        ["nested/deeper", [], ["delta.txt"]],
    ])
    assert out.get("walk") == want_walk, (
        f"os.walk yielded {out.get('walk')!r}, expected {want_walk!r}")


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
    name = ctx.unique_name("sim2real-scan-role-")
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
    name = ctx.unique_name("sim2real-scan-fn-")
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
