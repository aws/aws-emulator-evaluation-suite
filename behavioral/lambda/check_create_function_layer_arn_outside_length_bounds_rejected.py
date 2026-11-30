"""create-function-layer-arn-outside-length-bounds-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-layer-arn-outside-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_RUNTIME = "python3.13"
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
# The member constraints a refused Layers entry is reported against, the length bounds among them.
_LAYER_CONSTRAINTS = (
    "Member must have length less than or equal to 2048, "
    "Member must have length greater than or equal to 1, "
    "Member must satisfy regular expression pattern: "
    "((arn:(aws[a-zA-Z-]*)?:lambda:(eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\\d{1}:"
    "\\d{12}:layer:[a-zA-Z0-9-_]+:[0-9]+)|(arn:[a-zA-Z0-9-]+:lambda:::awslayer:[a-zA-Z0-9-_]+)), "
    "Member must not be null"
)
_HANDLER = (
    "import layer_marker\n"
    "def handler(event, context):\n"
    "    return {'marker': layer_marker.MARKER}\n"
)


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, body in files.items():
            zf.writestr(path, body)
    return buf.getvalue()


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _function_names(lam) -> set:
    names = set()
    for page in lam.get_paginator("list_functions").paginate():
        names.update(f["FunctionName"] for f in page["Functions"])
    return names


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 7):
                time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes no condition
                continue
            raise
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a Layers entry that is empty or longer than 2048 characters and
    creates nothing, while an ARN of a layer version the account owns attaches and is importable.
    """
    lam = ctx.client("lambda")
    raw = ctx.client("lambda", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-lyrlen-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))

    marker = uuid.uuid4().hex
    layer_name = ctx.unique_name("sim2real-lyrlen-")
    layer = lam.publish_layer_version(
        LayerName=layer_name,
        Content={"ZipFile": _zip({"python/layer_marker.py": f"MARKER = {marker!r}\n"})},
        CompatibleRuntimes=[_RUNTIME],
    )
    ctx.on_cleanup(_teardown(
        lambda v=layer["Version"]: lam.delete_layer_version(LayerName=layer_name, VersionNumber=v),
        "ResourceNotFoundException"))

    fn = ctx.unique_name("sim2real-lyrlen-")
    common = {
        "FunctionName": fn, "Runtime": _RUNTIME, "Role": role_arn,
        "Handler": "index.handler", "Code": {"ZipFile": _zip({"index.py": _HANDLER})},
        "Timeout": 10, "Tags": {"sim2real": CHECK},
    }

    empty = _refusal(lambda: raw.create_function(Layers=[""], **common))
    assert empty == ("ValidationException", (
        f"1 validation error detected: Value '[]' at 'layers' failed to satisfy constraint: "
        f"Member must satisfy constraint: [{_LAYER_CONSTRAINTS}]"
    )), f"an empty Layers entry was answered {empty!r}"

    too_long = "a" * 2049
    over = _refusal(lambda: raw.create_function(Layers=[too_long], **common))
    assert over == ("ValidationException", (
        f"1 validation error detected: Value '[{too_long}]' at 'layers' failed to satisfy "
        f"constraint: Member must satisfy constraint: [{_LAYER_CONSTRAINTS}]"
    )), f"a 2049-character Layers entry was answered {over[0]!r}: {over[1][-200:]!r}"

    assert fn not in _function_names(lam), "a refused CreateFunction still left the function listed"

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    created = _create_with_role_retry(lam, Layers=[layer["LayerVersionArn"]], **common)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    assert created["FunctionName"] == fn, f"created function is named {created['FunctionName']!r}"

    attached = [entry["Arn"] for entry in
                lam.get_function_configuration(FunctionName=fn).get("Layers", [])]
    assert attached == [layer["LayerVersionArn"]], (
        f"the function reports {len(attached)} attached layer(s), expected the one published"
    )

    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"invoking the function failed: {body!r}"
    assert body == {"marker": marker}, (
        f"the handler read {body!r} from the layer, expected the marker it was published with"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
