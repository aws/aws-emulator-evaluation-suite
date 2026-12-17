"""serverless-variant-weight-and-concurrency-update-applies-in-place."""
from __future__ import annotations

import io
import json
import re
import tarfile
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'serverless-variant-weight-and-concurrency-update-applies-in-place'
GROUP = 'endpoint-capacity'
SERVICES = ['sagemaker']

#: Longest single wait: a serverless endpoint reaching InService, or finishing an update.
_ENDPOINT_WAIT_S = 900
_VARIANT = "primary"
_MEMORY_MB = 2048
_SCALE = 7

#: The account of AWS's scikit-learn framework image registry in each Region (SageMaker docs:
#: Docker Registry Paths and Example Code).
_SKLEARN_REGISTRY = {
    "af-south-1": "455444449433",
    "ap-east-1": "651117190479",
    "ap-northeast-1": "354813040037",
    "ap-northeast-2": "366743142698",
    "ap-northeast-3": "867004704886",
    "ap-south-1": "720646828776",
    "ap-southeast-1": "121021644041",
    "ap-southeast-2": "783357654285",
    "ca-central-1": "341280168497",
    "eu-central-1": "492215442770",
    "eu-north-1": "662702820516",
    "eu-south-1": "978288397137",
    "eu-west-1": "141502667606",
    "eu-west-2": "764974769150",
    "eu-west-3": "659782779980",
    "me-south-1": "801668240914",
    "sa-east-1": "737474898029",
    "us-east-1": "683313688378",
    "us-east-2": "257758044811",
    "us-west-1": "746614075791",
    "us-west-2": "246618743249",
}


def _sklearn_image(region: str) -> str:
    """The scikit-learn 1.2-1 CPU inference image URI in ``region``."""
    account = _SKLEARN_REGISTRY.get(region)
    assert account, f"no scikit-learn framework image registry known for region {region!r}"
    return f"{account}.dkr.ecr.{region}.amazonaws.com/sagemaker-scikit-learn:1.2-1-cpu-py3"


_HANDLER = '''\
import json
import os


def model_fn(model_dir):
    with open(os.path.join(model_dir, "params.json")) as fh:
        return json.load(fh)


def input_fn(body, content_type):
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8")
    return json.loads(body)


def predict_fn(data, params):
    return {"scaled": [v * params["scale"] for v in data["values"]]}


def output_fn(prediction, accept):
    return json.dumps(prediction)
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


def _wait_budget(ctx, ceiling_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling_s
    return max(60.0, min(ceiling_s, left - 150.0))


def _model_archive() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in (("params.json", json.dumps({"scale": _SCALE})),
                           ("code/inference.py", _HANDLER)):
            data = text.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region where CreateBucket refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def empty_and_delete() -> None:
        listed = s3.list_objects_v2(Bucket=name).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _make_role(ctx, iam, name: str, bucket: str) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"],
         "Resource": f"arn:{arn.split(':')[1]}:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
            "logs:DescribeLogStreams", "cloudwatch:PutMetricData",
            "ecr:GetAuthorizationToken", "ecr:BatchGetImage",
            "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
         "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="serve", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="serve"), "NoSuchEntity"))
    return arn


def _create_model_when_role_usable(sm, **kwargs) -> None:
    # A new role is not assumable by the service for a few seconds and no API reports when it is.
    delay = 2.0
    for attempt in range(8):
        try:
            sm.create_model(**kwargs)
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "").lower()
            if exc.response["Error"]["Code"] != "ValidationException" or "assume" not in msg:
                raise
            if attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _wait_in_service(ctx, sm, name: str) -> dict:
    deadline = time.monotonic() + _wait_budget(ctx, _ENDPOINT_WAIT_S)
    delay = 2.0
    while True:
        desc = sm.describe_endpoint(EndpointName=name)
        status = desc["EndpointStatus"]
        if status == "InService":
            return desc
        assert status not in ("Failed", "OutOfService"), (
            f"endpoint reached {status!r}: {desc.get('FailureReason')!r}"
        )
        assert time.monotonic() < deadline, f"endpoint still {status!r} at the deadline"
        time.sleep(delay)
        delay = min(delay * 1.6, 20.0)


def _wait_concurrency(ctx, sm, name: str, want: int) -> dict:
    """DescribeEndpoint once the endpoint is InService with its variant at ``want`` concurrency."""
    deadline = time.monotonic() + _wait_budget(ctx, _ENDPOINT_WAIT_S)
    delay = 2.0
    while True:
        desc = sm.describe_endpoint(EndpointName=name)
        status = desc["EndpointStatus"]
        current = (desc["ProductionVariants"][0].get("CurrentServerlessConfig") or {})
        if status == "InService" and current.get("MaxConcurrency") == want:
            return desc
        assert status not in ("Failed", "OutOfService"), (
            f"endpoint reached {status!r}: {desc.get('FailureReason')!r}"
        )
        assert time.monotonic() < deadline, (
            f"endpoint is {status!r} with CurrentServerlessConfig {current!r} at the deadline; "
            f"expected InService at MaxConcurrency {want}"
        )
        time.sleep(delay)
        delay = min(delay * 1.6, 20.0)


def _delete_endpoint(ctx, sm, name: str) -> None:
    try:
        sm.delete_endpoint(EndpointName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationException":
            raise
    deadline = time.monotonic() + _wait_budget(ctx, 600)
    delay = 2.0
    while True:
        try:
            sm.describe_endpoint(EndpointName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint {name} still present after its delete")
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)


def _reap_log_group(logs, name: str) -> None:
    for _ in range(3):
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if not any(g["logGroupName"] == name for g in groups):
            return
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(2)
    raise AssertionError(f"log group {name} kept reappearing after its delete")


def _variant(desc: dict) -> dict:
    variants = desc["ProductionVariants"]
    assert [v["VariantName"] for v in variants] == [_VARIANT], (
        f"expected exactly the variant {_VARIANT!r}, got {[v['VariantName'] for v in variants]!r}"
    )
    return variants[0]


def _invoke(smr, name: str, values: list[int]) -> dict:
    resp = smr.invoke_endpoint(
        EndpointName=name, ContentType="application/json", Accept="application/json",
        Body=json.dumps({"values": values}).encode("utf-8"),
    )
    return json.loads(resp["Body"].read())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateEndpointWeightsAndCapacities raises a serverless variant's concurrency in place: the
    endpoint returns to InService under the same config, which keeps its own values, and it
    serves the same predictions before and after.
    """
    sm = ctx.client("sagemaker")
    smr = ctx.client("sagemaker-runtime", config=Config(read_timeout=150, retries={"max_attempts": 2}))
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-behav-smwc").lower()[:63]
    _make_bucket(ctx, s3, bucket)
    s3.put_object(Bucket=bucket, Key="model/model.tar.gz", Body=_model_archive())

    role_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-behav-smwc-role")[:64], bucket)

    image = _sklearn_image(ctx.region)
    model = ctx.unique_name("sim2real-behav-smwc-model")[:63]
    _create_model_when_role_usable(
        sm, ModelName=model, ExecutionRoleArn=role_arn,
        PrimaryContainer={
            "Image": image,
            "ModelDataUrl": f"s3://{bucket}/model/model.tar.gz",
            "Environment": {"SAGEMAKER_PROGRAM": "inference.py",
                            "SAGEMAKER_SUBMIT_DIRECTORY": "/opt/ml/model/code"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: sm.delete_model(ModelName=model), "ValidationException"))

    config = ctx.unique_name("sim2real-behav-smwc-cfg")[:63]
    sm.create_endpoint_config(
        EndpointConfigName=config,
        ProductionVariants=[{
            "VariantName": _VARIANT, "ModelName": model, "InitialVariantWeight": 1.0,
            "ServerlessConfig": {"MemorySizeInMB": _MEMORY_MB, "MaxConcurrency": 1},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_endpoint_config(EndpointConfigName=config), "ValidationException"))

    endpoint = ctx.unique_name("sim2real-behav-smwc-ep")[:63]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/sagemaker/Endpoints/{endpoint}"))
    created_arn = sm.create_endpoint(
        EndpointName=endpoint, EndpointConfigName=config,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["EndpointArn"]
    ctx.on_cleanup(lambda: _delete_endpoint(ctx, sm, endpoint))
    assert re.fullmatch(r"arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:endpoint/[a-z0-9-]+",
                        created_arn), f"CreateEndpoint returned a malformed EndpointArn {created_arn!r}"

    before = _variant(_wait_in_service(ctx, sm, endpoint))
    assert before.get("CurrentServerlessConfig") == {"MemorySizeInMB": _MEMORY_MB, "MaxConcurrency": 1}, (
        f"new variant reports CurrentServerlessConfig {before.get('CurrentServerlessConfig')!r}"
    )
    assert before.get("CurrentWeight") == 1.0, f"new variant weight {before.get('CurrentWeight')!r}"
    served = _invoke(smr, endpoint, [1, 2, 3])
    assert served == {"scaled": [_SCALE, 2 * _SCALE, 3 * _SCALE]}, (
        f"before the update the endpoint answered {served!r}"
    )

    updated = sm.update_endpoint_weights_and_capacities(
        EndpointName=endpoint,
        DesiredWeightsAndCapacities=[{
            "VariantName": _VARIANT, "ServerlessUpdateConfig": {"MaxConcurrency": 2},
        }],
    )
    assert updated["EndpointArn"] == created_arn, (
        f"the update answered EndpointArn {updated['EndpointArn']!r}, not the endpoint's own ARN"
    )

    desc = _wait_concurrency(ctx, sm, endpoint, 2)
    after = _variant(desc)
    assert desc["EndpointConfigName"] == config, (
        f"an in-place update moved the endpoint to config {desc['EndpointConfigName']!r}"
    )
    assert after.get("CurrentServerlessConfig") == {"MemorySizeInMB": _MEMORY_MB, "MaxConcurrency": 2}, (
        f"after the update CurrentServerlessConfig is {after.get('CurrentServerlessConfig')!r}"
    )
    assert after.get("CurrentWeight") == 1.0, (
        f"a capacity-only update changed the variant weight to {after.get('CurrentWeight')!r}"
    )

    stored = sm.describe_endpoint_config(EndpointConfigName=config)["ProductionVariants"][0]
    assert stored.get("ServerlessConfig") == {"MemorySizeInMB": _MEMORY_MB, "MaxConcurrency": 1}, (
        f"the endpoint config itself changed to {stored.get('ServerlessConfig')!r}"
    )
    assert stored.get("InitialVariantWeight") == 1.0, (
        f"the endpoint config weight changed to {stored.get('InitialVariantWeight')!r}"
    )

    served = _invoke(smr, endpoint, [4, 5])
    assert served == {"scaled": [4 * _SCALE, 5 * _SCALE]}, (
        f"after the update the endpoint answered {served!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
