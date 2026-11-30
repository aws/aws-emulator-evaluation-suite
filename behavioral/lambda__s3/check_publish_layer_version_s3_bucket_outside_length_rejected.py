"""publish-layer-version-s3-bucket-outside-length-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-layer-version-s3-bucket-outside-length-rejected"
GROUP = "layers"
SERVICES = ["lambda", "s3"]

_HANDLER = """
import os

import layer_token


def handler(event, context):
    return {"token": layer_token.TOKEN, "on_opt": os.path.isfile("/opt/python/layer_token.py")}
"""

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_KEY = "layers/token.zip"


def _zip(files: dict[str, str]) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, text in files.items():
            archive.writestr(path, text)
    return raw.getvalue()


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _gone_ok(undo, *absent_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until ``reads`` reads in a row find it absent; raise when the budget ends."""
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


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lyrs3-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_gone_ok(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))
    return arn


def _own_bucket(ctx, s3) -> str:
    """A bucket whose name is exactly 63 characters, the longest the layer content accepts."""
    name = (ctx.unique_name("sim2real-lyrs3-") + "-" + "a" * 63)[:63]
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _create_when_role_assumable(lam, **kwargs) -> dict:
    """CreateFunction, waiting out a just-created role that Lambda cannot assume yet."""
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
            time.sleep(delay)  # IAM propagation exposes no condition to poll
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _until_active(lam, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function reached state {state!r}, not Active"
        assert time.monotonic() < deadline, "function still Pending after 120s"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """PublishLayerVersion refuses a Content.S3Bucket of 2 or 64 characters and publishes nothing;
    a 63-character bucket publishes version 1, whose archive a function then imports from /opt.
    """
    lam = ctx.client("lambda")
    # the SDK would refuse a 2-character bucket itself; the service must be the one to answer it
    raw = ctx.client("lambda", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    role_arn = _own_role(ctx)
    bucket = _own_bucket(ctx, s3)
    assert len(bucket) == 63, f"the bucket name is {len(bucket)} characters, expected 63"

    token = ctx.unique_name("tok-")
    s3.put_object(Bucket=bucket, Key=_KEY,
                  Body=_zip({"python/layer_token.py": f"TOKEN = {token!r}\n"}))
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchKey"))

    layer = ctx.unique_name("sim2real-lyrs3-")
    for value in ("ab", bucket + "b"):
        got = _refusal(lambda v=value: raw.publish_layer_version(
            LayerName=layer, Content={"S3Bucket": v, "S3Key": _KEY},
            CompatibleRuntimes=["python3.13"]))
        bound = "greater than or equal to 3" if len(value) < 3 else "less than or equal to 63"
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{value}' at 'content.s3Bucket' failed to "
            f"satisfy constraint: Member must have length {bound}",
        )
        assert got == want, f"a {len(value)}-character S3Bucket was answered {got!r}, expected {want!r}"

    listed = lam.list_layer_versions(LayerName=layer)["LayerVersions"]
    assert listed == [], f"the refused publishes left layer versions {listed!r}"

    published = lam.publish_layer_version(
        LayerName=layer, Content={"S3Bucket": bucket, "S3Key": _KEY},
        CompatibleRuntimes=["python3.13"])
    version = published["Version"]
    ctx.on_cleanup(_gone_ok(
        lambda: lam.delete_layer_version(LayerName=layer, VersionNumber=version),
        "ResourceNotFoundException"))
    assert version == 1, f"the first accepted publish created version {version!r}, expected 1"

    fn = ctx.unique_name("sim2real-lyrs3-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_when_role_assumable(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _zip({"app.py": _HANDLER})}, Timeout=15,
        Layers=[published["LayerVersionArn"]], Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    _until_active(lam, fn)

    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    assert "FunctionError" not in out, (
        f"invoke reported {out.get('FunctionError')!r}: {out['Payload'].read()[:300]!r}"
    )
    body = json.loads(out["Payload"].read())
    assert body == {"token": token, "on_opt": True}, (
        f"the function read {body!r} from its layer, expected token {token!r} under /opt"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
