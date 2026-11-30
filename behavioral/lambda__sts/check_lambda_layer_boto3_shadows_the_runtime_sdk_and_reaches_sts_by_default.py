"""lambda-layer-boto3-shadows-the-runtime-sdk-and-reaches-sts-by-default."""
from __future__ import annotations

import importlib.util
import json
import time
import zipfile
from io import BytesIO
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-layer-boto3-shadows-the-runtime-sdk-and-reaches-sts-by-default"
GROUP = "in-function-sdk"
SERVICES = ["lambda", "sts"]

_TAGS = {"sim2real": CHECK}

_HANDLER = r"""
import os

import boto3
import botocore


def handler(event, context):
    sts = boto3.client('sts', region_name=os.environ['AWS_REGION'])
    identity = sts.get_caller_identity()
    return {
        'boto3_file': boto3.__file__,
        'botocore_file': botocore.__file__,
        'boto3_version': boto3.__version__,
        'arn': identity['Arn'],
    }
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A boto3 published in a layer's python/ directory is imported ahead of the runtime's copy
    and reaches STS through default endpoint resolution as the function's role session.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/packaging-layers.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    layer_name = ctx.unique_name("sim2real-sdklayer-")
    layer = lam.publish_layer_version(
        LayerName=layer_name,
        Content={"ZipFile": _zip(_vendored_sdk(("sts",), root="python/"))},
        CompatibleRuntimes=["python3.13"],
    )
    ctx.on_cleanup(_teardown(
        lambda v=layer["Version"]: lam.delete_layer_version(
            LayerName=layer_name, VersionNumber=v),
        "ResourceNotFoundException"))
    role_name, role_arn = _role(ctx, iam, "sim2real-sdklayer-role-", [])
    fn = _function(ctx, lam, "sim2real-sdklayer-fn-", role_arn, "python3.13", "index.handler",
                   _zip({"index.py": _HANDLER}), Layers=[layer["LayerVersionArn"]])

    got = _invoke(ctx, lam, fn, {})
    assert got["boto3_file"] == "/opt/python/boto3/__init__.py", (
        f"the function must import the layer's boto3, it imported {got['boto3_file']!r}"
    )
    assert got["botocore_file"] == "/opt/python/botocore/__init__.py", (
        f"the function must import the layer's botocore, it imported {got['botocore_file']!r}"
    )
    assert got["boto3_version"] == boto3.__version__, (
        f"the layer's boto3 is {boto3.__version__!r}, the function reported "
        f"{got['boto3_version']!r}"
    )
    partition = role_arn.split(":")[1]
    want = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{fn}"
    assert got["arn"] == want, (
        f"GetCallerIdentity inside the function answered {got['arn']!r}, expected {want!r}"
    )


def _vendored_sdk(services: tuple[str, ...], root: str = "") -> dict[str, bytes]:
    """The runner's own boto3 and its dependencies as zip entries under *root*, with only the
    models of *services* kept so the package stays small."""
    files: dict[str, bytes] = {}
    for module in ("boto3", "botocore", "s3transfer", "jmespath", "dateutil", "urllib3", "six"):
        spec = importlib.util.find_spec(module)
        assert spec is not None and spec.origin, f"the runner has no {module!r} to package"
        origin = Path(spec.origin)
        if origin.name != "__init__.py":
            files[root + origin.name] = origin.read_bytes()
            continue
        for path in sorted(origin.parent.rglob("*")):
            rel = path.relative_to(origin.parent.parent)
            parts = rel.parts
            if path.is_dir() or "__pycache__" in parts:
                continue
            if parts[1:2] == ("data",) and len(parts) > 3 and parts[2] not in services:
                continue
            files[root + rel.as_posix()] = path.read_bytes()
    return files
def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is one of *not_found*."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = None if ctx is None else ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = None if ctx is None else ctx.time_left()
    return left is not None and left <= 6.0


def _role(ctx, iam, prefix: str, statements: list[dict]) -> tuple[str, str]:
    """A Lambda execution role holding only *statements*; no log writes, so no log group is left."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return name, arn


def _zip(files: dict[str, bytes | str]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in sorted(files.items()):
            zf.writestr(path, data)
    return buf.getvalue()


def _function(ctx, lam, prefix: str, role_arn: str, runtime: str, handler: str, code: bytes,
              **extra) -> str:
    """Create a function, retrying while its new role propagates, and wait until it is Active."""
    name = ctx.unique_name(prefix)
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime=runtime, Role=role_arn, Handler=handler,
                Code={"ZipFile": code}, Timeout=30, MemorySize=512, Tags=_TAGS, **extra,
            )
            break
        except ClientError as exc:
            propagating = (exc.response["Error"]["Code"] == "InvalidParameterValueException"
                           and "assumed" in str(exc))
            if not propagating or time.monotonic() > deadline:
                if propagating and _budget_spent(ctx):
                    raise TimeoutError("run budget ended while the role propagated") from exc
                raise
            time.sleep(2.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    timeout = _budget_s(ctx, 150.0)
    deadline = time.monotonic() + timeout
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return name
        assert conf["State"] == "Pending", f"function {name} became {conf['State']!r}: {conf!r}"
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name} was Pending")
            raise AssertionError(f"function {name} still Pending after {timeout:.0f}s")
        time.sleep(2.0)


def _invoke(ctx, lam, name: str, event: dict) -> dict:
    """Invoke and decode; a handler error fails the check with the runtime's error payload.

    Retries while a just-granted permission is still denied inside the function.
    """
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while True:
        response = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
        payload = json.loads(response["Payload"].read() or b"null")
        assert "FunctionError" not in response, (
            f"{name} raised {response['FunctionError']!r}: {payload!r}"
        )
        if not (isinstance(payload, dict) and payload.get("propagating")):
            return payload
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name}'s role was denied")
            raise AssertionError(f"{name}'s role was still denied: {payload!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
