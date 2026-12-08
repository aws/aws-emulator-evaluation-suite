"""publish-layer-version-twenty-mib-zipfile-serves-its-bytes."""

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

CHECK = "publish-layer-version-twenty-mib-zipfile-serves-its-bytes"
GROUP = "code_package_size"
SERVICES = ["lambda"]

_LAYER_PAYLOAD_BYTES = 20 * 1024 * 1024
_READER_SOURCE = """\
import hashlib
import os

LAYER_FILE = "/opt/blob/data.bin"


def handler(event, context):
    digest = hashlib.sha256()
    with open(LAYER_FILE, "rb") as fh:
        while True:
            block = fh.read(1 << 20)
            if not block:
                break
            digest.update(block)
    return {"bytes": os.path.getsize(LAYER_FILE), "digest": digest.hexdigest()}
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _layer_archive(blob: bytes) -> bytes:
    """A layer zip whose one member, stored uncompressed, unpacks to /opt/blob/data.bin."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("blob/data.bin", blob, compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def _function_archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("reader.py", _READER_SOURCE)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    """A role Lambda may assume, with no permissions attached; the handler calls nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-layer20-role-")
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


def _poll_active(lam, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        if state == "Failed":
            raise AssertionError("function using the layer entered Failed")
        if time.monotonic() > deadline:
            raise AssertionError(f"function not Active within {budget_s}s: {state!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A 20 MiB layer zip uploaded in the PublishLayerVersion request is stored whole: CodeSize and
    CodeSha256 describe the zip, a function using the layer reads every byte under /opt, and a
    deleted version no longer reads back.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    blob = random.Random(2020).randbytes(_LAYER_PAYLOAD_BYTES)
    archive = _layer_archive(blob)
    want_sha = base64.b64encode(hashlib.sha256(archive).digest()).decode()

    layer = ctx.unique_name("sim2real-layer20-")
    published = lam.publish_layer_version(
        LayerName=layer,
        Description="sim2real twenty MiB layer archive",
        Content={"ZipFile": archive},
        CompatibleRuntimes=["python3.12"],
    )
    version = published["Version"]
    ctx.on_cleanup(_teardown(
        lambda v=version: lam.delete_layer_version(LayerName=layer, VersionNumber=v),
        "ResourceNotFoundException",
    ))
    layer_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:layer:{layer}"
    assert (published["LayerArn"], published["LayerVersionArn"], version) == (
        layer_arn, f"{layer_arn}:1", 1
    ), (
        f"PublishLayerVersion returned ({published['LayerArn']!r}, "
        f"{published['LayerVersionArn']!r}, {version!r}), expected version 1 of {layer_arn!r}"
    )
    content = published["Content"]
    assert (content["CodeSize"], content["CodeSha256"]) == (len(archive), want_sha), (
        f"PublishLayerVersion Content reported ({content['CodeSize']!r}, "
        f"{content['CodeSha256']!r}), expected ({len(archive)}, {want_sha!r})"
    )

    read = lam.get_layer_version(LayerName=layer, VersionNumber=version)["Content"]
    assert (read["CodeSize"], read["CodeSha256"]) == (len(archive), want_sha), (
        f"GetLayerVersion Content reported ({read['CodeSize']!r}, {read['CodeSha256']!r}), "
        f"expected ({len(archive)}, {want_sha!r})"
    )

    role_arn = _execution_role(ctx)
    fn = ctx.unique_name("sim2real-layer20-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_when_role_assumable(
        lam,
        FunctionName=fn,
        Runtime="python3.12",
        Handler="reader.handler",
        Role=role_arn,
        Code={"ZipFile": _function_archive()},
        Layers=[published["LayerVersionArn"]],
        MemorySize=256,
        Timeout=60,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _poll_active(lam, fn, min(120.0, ctx.time_left() - 60))

    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    assert "FunctionError" not in out, f"layer reader raised: {out.get('FunctionError')!r}"
    served = json.loads(out["Payload"].read())
    want_served = {"bytes": len(blob), "digest": hashlib.sha256(blob).hexdigest()}
    assert served == want_served, f"function read {served!r} from the layer, expected {want_served!r}"

    lam.delete_layer_version(LayerName=layer, VersionNumber=version)
    gone = _refusal(lambda: lam.get_layer_version(LayerName=layer, VersionNumber=version))
    want_gone = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert gone == want_gone, f"deleted layer version read back {gone!r}, expected {want_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
