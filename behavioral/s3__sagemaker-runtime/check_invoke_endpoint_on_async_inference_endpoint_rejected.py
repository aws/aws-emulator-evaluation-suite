"""invoke-endpoint-on-async-inference-endpoint-rejected."""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-endpoint-on-async-inference-endpoint-rejected"
GROUP = "async-inference"
SERVICES = ["s3", "sagemaker-runtime"]

_ENDPOINT_WAIT_S = 1200.0
_OUTPUT_WAIT_S = 600.0
_GONE_WAIT_S = 600.0
_IMAGE = "pytorch-inference:2.1.0-cpu-py310"

# The served model answers with the size and SHA-256 of the exact bytes it was handed.
_HANDLER = '''
import hashlib
import json


def model_fn(model_dir):
    return {"marker": "digest-v1"}


def input_fn(body, content_type):
    return body.encode("utf-8") if isinstance(body, str) else bytes(body)


def predict_fn(data, model):
    return {"model": model["marker"], "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def output_fn(prediction, accept):
    return json.dumps(prediction, sort_keys=True)
'''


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


def _sm_missing(exc: ClientError) -> bool:
    """SageMaker answers a missing model, config or endpoint with this not-found message."""
    err = exc.response["Error"]
    return err["Code"] == "ValidationException" and err.get("Message", "").startswith("Could not find")


def _sm_teardown(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if not _sm_missing(exc):
                raise

    return run_undo


def _until(ctx, what: str, probe, budget_s: float):
    """Poll ``probe`` until it returns something other than None, bounded by the check's time."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(budget_s, left - 150.0))
    delay = 2.0
    while True:
        got = probe()
        if got is not None:
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(2.0)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_endpoint(sm, name: str) -> None:
    """Delete the endpoint once it is no longer changing, then wait until it is gone."""
    deadline = time.monotonic() + _GONE_WAIT_S
    delay = 2.0
    deleted = False
    while True:
        try:
            status = sm.describe_endpoint(EndpointName=name)["EndpointStatus"]
        except ClientError as exc:
            if _sm_missing(exc):
                return
            raise
        if not deleted and status not in ("Creating", "Updating", "SystemUpdating", "RollingBack"):
            sm.delete_endpoint(EndpointName=name)
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint {name} still {status} after {_GONE_WAIT_S:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _model_archive() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = _HANDLER.encode("utf-8")
        info = tarfile.TarInfo("code/inference.py")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _s3_uri(uri: str) -> tuple[str, str]:
    parsed = urlparse(uri)
    assert parsed.scheme == "s3" and parsed.netloc, f"expected an s3:// URI, got {uri!r}"
    return parsed.netloc, parsed.path.lstrip("/")


def _keys_under(s3, bucket: str, prefix: str) -> set:
    keys = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.update(o["Key"] for o in page.get("Contents", []))
    return keys


def _object_or_none(s3, bucket: str, key: str):
    try:
        return s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchKey":
            return None
        raise


def _async_endpoint(ctx, base: str, bucket: str) -> str:
    """Create the role, model, async config and endpoint, all deleted at the end; return its name."""
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "sagemaker.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=base, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:{partition}:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:{partition}:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["ecr:GetAuthorizationToken", "ecr:BatchGetImage",
                                       "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents", "logs:DescribeLogStreams",
                                       "cloudwatch:PutMetricData"], "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=base, PolicyName="async-inference", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=base, PolicyName="async-inference"),
                             "NoSuchEntity"))

    s3.put_object(Bucket=bucket, Key="model/model.tar.gz", Body=_model_archive())
    # external-identity: the framework serving image is published by AWS in this Region.
    image = f"763104351884.dkr.ecr.{ctx.region}.amazonaws.com/{_IMAGE}"
    container = {"Image": image, "ModelDataUrl": f"s3://{bucket}/model/model.tar.gz",
                 "Environment": {"SAGEMAKER_PROGRAM": "inference.py",
                                 "SAGEMAKER_SUBMIT_DIRECTORY": "/opt/ml/model/code"}}
    delay = 2.0
    for attempt in range(10):
        try:
            sm.create_model(ModelName=base, ExecutionRoleArn=role_arn, PrimaryContainer=container,
                            Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # A new role is refused until SageMaker can assume it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    ctx.on_cleanup(_sm_teardown(lambda: sm.delete_model(ModelName=base)))

    sm.create_endpoint_config(
        EndpointConfigName=base,
        ProductionVariants=[{"VariantName": "primary", "ModelName": base,
                             "InstanceType": "ml.m5.large", "InitialInstanceCount": 1}],
        AsyncInferenceConfig={"OutputConfig": {"S3OutputPath": f"s3://{bucket}/out",
                                               "S3FailurePath": f"s3://{bucket}/fail"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_sm_teardown(lambda: sm.delete_endpoint_config(EndpointConfigName=base)))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/sagemaker/Endpoints/{base}"))
    sm.create_endpoint(EndpointName=base, EndpointConfigName=base,
                       Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_endpoint(sm, base))

    def in_service():
        desc = sm.describe_endpoint(EndpointName=base)
        status = desc["EndpointStatus"]
        if status == "Failed":
            raise AssertionError(f"endpoint creation failed: {desc.get('FailureReason')!r}")
        return desc if status == "InService" else None

    _until(ctx, "endpoint InService", in_service, _ENDPOINT_WAIT_S)
    return base


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An endpoint with an asynchronous inference configuration refuses a real-time InvokeEndpoint
    with ValidationError and writes nothing to its output path, while InvokeEndpointAsync of the
    same bytes from S3 is served and its result lands at the returned OutputLocation.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/async-inference.html
    """
    s3 = ctx.client("s3")
    smr = ctx.client("sagemaker-runtime")
    base = ctx.unique_name("sim2real-xsvc-smrs-")
    bucket = base.lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    endpoint = _async_endpoint(ctx, base, bucket)
    payload = f"realtime {base} ".encode() + bytes(range(64))

    try:
        answer = smr.invoke_endpoint(EndpointName=endpoint, Body=payload,
                                     ContentType="application/octet-stream")
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        raise AssertionError(f"InvokeEndpoint on an async endpoint was served: {answer.get('Body')!r}")
    expected = ("ValidationError", f"Endpoint {endpoint} does not support this inference type.")
    assert got == expected, f"refusal was {got!r}, expected {expected!r}"
    after_refusal = _keys_under(s3, bucket, "out/") | _keys_under(s3, bucket, "fail/")
    assert after_refusal == set(), (
        f"objects appeared after the refused InvokeEndpoint: {sorted(after_refusal)!r}"
    )

    s3.put_object(Bucket=bucket, Key="in/payload.bin", Body=payload)
    resp = smr.invoke_endpoint_async(
        EndpointName=endpoint, InputLocation=f"s3://{bucket}/in/payload.bin",
        ContentType="application/octet-stream",
    )
    out_bucket, out_key = _s3_uri(resp["OutputLocation"])
    assert out_bucket == bucket and out_key.startswith("out/"), (
        f"OutputLocation {resp['OutputLocation']!r} is not under the configured output path"
    )
    body = _until(ctx, f"result at {out_key}", lambda: _object_or_none(s3, bucket, out_key),
                  _OUTPUT_WAIT_S)
    want = {"model": "digest-v1", "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    assert json.loads(body) == want, f"async result was {body[:300]!r}, expected {want!r}"

    # Once the later async request has completed, the refused call still has written nothing.
    written = _keys_under(s3, bucket, "out/")
    assert written == {out_key}, f"objects under out/ were {sorted(written)!r}, expected only {out_key!r}"
    failed = _keys_under(s3, bucket, "fail/")
    assert failed == set(), f"objects under fail/ were {sorted(failed)!r}, expected none"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
