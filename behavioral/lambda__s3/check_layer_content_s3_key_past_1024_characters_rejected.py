"""layer-content-s3-key-past-1024-characters-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-content-s3-key-past-1024-characters-rejected"
GROUP = "layers"
SERVICES = ["lambda", "s3"]

_RUNTIME = "python3.13"
_KEY_MAX = 1024
_MARKER = "layer archive read from the longest permitted key"
_HANDLER_SRC = (
    "def handler(event, context):\n"
    "    with open('/opt/layer-marker.txt') as fh:\n"
    "        return {'marker': fh.read()}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _zip(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return buf.getvalue()


def _layer_versions(lam, layer: str) -> list[int]:
    pages = lam.get_paginator("list_layer_versions").paginate(LayerName=layer)
    return [v["Version"] for page in pages for v in page["LayerVersions"]]


def _make_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _make_role(ctx, iam, name: str) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"
    ))
    return arn


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "cannot be assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """PublishLayerVersion takes an archive from an S3 key of exactly 1024 characters and mounts it
    under /opt, and refuses a Content.S3Key of 1025 characters or of none, publishing nothing.
    """
    lam = ctx.client("lambda")
    raw_lam = ctx.client("lambda", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-llsk-")
    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    prefix = "layers/"
    longest_key = prefix + "z" * (_KEY_MAX - len(prefix))
    assert len(longest_key) == _KEY_MAX, f"key built with {len(longest_key)} characters"
    s3.put_object(Bucket=bucket, Key=longest_key, Body=_zip("layer-marker.txt", _MARKER))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=longest_key), "NoSuchKey"))

    layer = ctx.unique_name("sim2real-llsk-layer-")
    published = lam.publish_layer_version(
        LayerName=layer, Content={"S3Bucket": bucket, "S3Key": longest_key},
        CompatibleRuntimes=[_RUNTIME],
    )
    version = published["Version"]
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_layer_version(LayerName=layer, VersionNumber=version),
        "ResourceNotFoundException",
    ))
    assert version == 1, f"the first version of a new layer was numbered {version!r}, expected 1"

    role_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-llsk-role-"))
    fn = ctx.unique_name("sim2real-llsk-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_with_role_retry(
        lam, FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _zip("index.py", _HANDLER_SRC)}, Layers=[published["LayerVersionArn"]],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    assert "FunctionError" not in out, f"the function using the layer errored: {out['Payload'].read()[:300]!r}"
    body = json.loads(out["Payload"].read())
    assert body == {"marker": _MARKER}, f"/opt did not hold the archive from the 1024-character key: {body!r}"

    over_key = longest_key + "z"
    for label, key, expected_msg in (
        ("1025 characters", over_key,
         f"1 validation error detected: Value '{over_key}' at 'content.s3Key' failed to satisfy "
         "constraint: Member must have length less than or equal to 1024"),
        ("empty", "",
         "1 validation error detected: Value '' at 'content.s3Key' failed to satisfy constraint: "
         "Member must have length greater than or equal to 1"),
    ):
        refused_layer = ctx.unique_name("sim2real-llsk-bad-")
        code, msg = _refusal(lambda n=refused_layer, k=key: raw_lam.publish_layer_version(
            LayerName=n, Content={"S3Bucket": bucket, "S3Key": k}, CompatibleRuntimes=[_RUNTIME],
        ))
        assert (code, msg) == ("ValidationException", expected_msg), (
            f"a Content.S3Key of {label} gave {(code, msg[:200])!r}, expected ValidationException "
            f"with {expected_msg[-90:]!r}"
        )
        leaked = _layer_versions(lam, refused_layer)
        for v in leaked:
            ctx.on_cleanup(_teardown(
                lambda n=refused_layer, num=v: lam.delete_layer_version(LayerName=n, VersionNumber=num),
                "ResourceNotFoundException",
            ))
        assert leaked == [], f"the refused publish ({label} key) left layer versions {leaked!r}"

    assert _layer_versions(lam, layer) == [1], (
        f"the accepted layer's versions changed after the refusals: {_layer_versions(lam, layer)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
