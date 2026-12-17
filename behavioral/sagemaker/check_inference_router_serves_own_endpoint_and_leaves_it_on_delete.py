"""inference-router-serves-own-endpoint-and-leaves-it-on-delete."""
from __future__ import annotations

import io
import json
import re
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inference-router-serves-own-endpoint-and-leaves-it-on-delete"
GROUP = "data-plane"
SERVICES = ["sagemaker"]

_ENDPOINT_WAIT_S = 1200.0
_ROUTER_WAIT_S = 600.0
_GONE_WAIT_S = 600.0
_ROLE_RETRY_ATTEMPTS = 10
_IMAGE_REPO = "pytorch-inference:2.1.0-cpu-py310"
_TARGET = "scorer"

# Model code run by the framework container: it scales every input value by a factor that
# only the loaded model holds, so the answer can come only from the container.
_INFERENCE_PY = '''
import json


def model_fn(model_dir):
    return {"factor": 7}


def input_fn(body, content_type):
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8")
    return json.loads(body)


def predict_fn(data, model):
    return [v * model["factor"] for v in data["values"]]


def output_fn(prediction, accept):
    return json.dumps({"scaled": prediction})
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


def _left(ctx, cap: float, floor: float = 60.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 60.0))


def _model_tarball() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = _INFERENCE_PY.encode("utf-8")
        info = tarfile.TarInfo("code/inference.py")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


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


def _delete_endpoint_and_wait(sm, name: str, budget_s: float) -> None:
    try:
        sm.delete_endpoint(EndpointName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sm.describe_endpoint(EndpointName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still present {budget_s}s after its delete")
        time.sleep(2.0)


def _delete_router_and_wait(sm, name: str, budget_s: float) -> None:
    """Delete the router once no operation holds it, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = sm.describe_inference_router(InferenceRouterName=name)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if state not in ("Creating", "Updating", "Deleting"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"inference router still {state!r} after {budget_s}s")
        time.sleep(2.0)
    try:
        sm.delete_inference_router(InferenceRouterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    while True:
        try:
            sm.describe_inference_router(InferenceRouterName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"inference router still present {budget_s}s after its delete")
        time.sleep(2.0)


def _execution_role(ctx, bucket: str) -> str:
    """A role SageMaker assumes to pull the framework image, read the model and write its logs."""
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role = ctx.unique_name("sim2real-behav-smir-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                        "ecr:BatchCheckLayerAvailability"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                        "logs:DescribeLogStreams"],
             "Resource": f"arn:{partition}:logs:*:*:log-group:/aws/sagemaker/*"},
            {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="model-serving", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="model-serving"), "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An inference router over the caller's own InService endpoint reports that destination
    Routable, answers InvokeInferenceRouter with the container's computed result and names the
    endpoint that served it, and DeleteInferenceRouter leaves the endpoint InService.
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    runtime = ctx.client("sagemaker-inference-router-runtime")

    bucket = ctx.unique_name("sim2real-behav-smir-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="model/model.tar.gz", Body=_model_tarball())
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key="model/model.tar.gz"), "NoSuchBucket"))

    role_arn = _execution_role(ctx, bucket)

    model = ctx.unique_name("sim2real-behav-smir-model-")
    image = f"763104351884.dkr.ecr.{ctx.region}.amazonaws.com/{_IMAGE_REPO}"
    for attempt in range(_ROLE_RETRY_ATTEMPTS):
        try:
            sm.create_model(
                ModelName=model,
                ExecutionRoleArn=role_arn,
                PrimaryContainer={
                    "Image": image,
                    "ModelDataUrl": f"s3://{bucket}/model/model.tar.gz",
                    "Environment": {"SAGEMAKER_PROGRAM": "inference.py",
                                    "SAGEMAKER_SUBMIT_DIRECTORY": "/opt/ml/model/code"},
                },
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it; nothing reports when.
            if (exc.response["Error"]["Code"] != "ValidationException"
                    or attempt == _ROLE_RETRY_ATTEMPTS - 1):
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    ctx.on_cleanup(_teardown(lambda: sm.delete_model(ModelName=model), "ValidationException"))

    config = ctx.unique_name("sim2real-behav-smir-cfg-")
    sm.create_endpoint_config(
        EndpointConfigName=config,
        ProductionVariants=[{"VariantName": "AllTraffic", "ModelName": model,
                             "InstanceType": "ml.c5.large", "InitialInstanceCount": 1}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_endpoint_config(EndpointConfigName=config), "ValidationException"))

    endpoint = ctx.unique_name("sim2real-behav-smir-ep-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/sagemaker/Endpoints/{endpoint}"))
    endpoint_arn = sm.create_endpoint(
        EndpointName=endpoint, EndpointConfigName=config,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["EndpointArn"]
    ctx.on_cleanup(lambda: _delete_endpoint_and_wait(sm, endpoint, _GONE_WAIT_S))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:endpoint/"
        rf"{re.escape(endpoint.lower())}", endpoint_arn
    ), f"CreateEndpoint returned an ARN of an unexpected shape: {endpoint_arn!r}"

    deadline = time.monotonic() + _left(ctx, _ENDPOINT_WAIT_S)
    while True:
        status = sm.describe_endpoint(EndpointName=endpoint)
        if status["EndpointStatus"] in ("InService", "Failed"):
            break
        assert time.monotonic() < deadline, (
            f"endpoint did not reach a terminal status; last {status['EndpointStatus']!r}")
        time.sleep(2.0)
    assert status["EndpointStatus"] == "InService", (
        f"endpoint reached {status['EndpointStatus']!r}, expected InService")

    router = ctx.unique_name("sim2real-behav-smir-ir-")
    router_arn = sm.create_inference_router(
        InferenceRouterName=router,
        RoutingTargets=[{"Name": _TARGET, "Destinations": [{"ResourceArn": endpoint_arn}]}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["InferenceRouterArn"]
    ctx.on_cleanup(lambda: _delete_router_and_wait(sm, router, _GONE_WAIT_S))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:inference-router/"
        rf"{re.escape(router)}", router_arn
    ), f"CreateInferenceRouter returned an ARN of an unexpected shape: {router_arn!r}"

    deadline = time.monotonic() + _left(ctx, _ROUTER_WAIT_S)
    while True:
        desc = sm.describe_inference_router(InferenceRouterName=router)
        if desc["Status"] in ("InService", "Failed"):
            break
        assert time.monotonic() < deadline, (
            f"router did not reach a terminal status; last {desc['Status']!r}")
        time.sleep(2.0)
    assert desc["Status"] == "InService", f"router reached {desc['Status']!r}, expected InService"
    assert desc["InferenceRouterArn"] == router_arn, (
        "DescribeInferenceRouter named a different router ARN than CreateInferenceRouter returned")
    targets = desc["RoutingTargets"]
    assert [t["Name"] for t in targets] == [_TARGET], (
        f"expected the one routing target {_TARGET!r}, got {[t['Name'] for t in targets]!r}")
    assert targets[0].get("RoutingPreference") == "LocalRegionFirst", (
        f"expected the default RoutingPreference LocalRegionFirst, got "
        f"{targets[0].get('RoutingPreference')!r}")
    dests = targets[0]["Destinations"]
    assert [d["ResourceArn"] for d in dests] == [endpoint_arn], (
        "the routing target does not list exactly the endpoint it was created with")
    assert dests[0].get("RoutingStatus") == "Routable", (
        f"an InService endpoint of the caller's own should be Routable, got "
        f"{dests[0].get('RoutingStatus')!r}")

    answer = runtime.invoke_inference_router(
        InferenceRouterName=router, RoutingTargetName=_TARGET,
        Body=json.dumps({"values": [1, 2, 5]}).encode("utf-8"),
        ContentType="application/json", Accept="application/json",
    )
    served = json.loads(answer["Body"].read())
    assert served == {"scaled": [7, 14, 35]}, (
        f"expected the container's result {{'scaled': [7, 14, 35]}}, got {served!r}")
    assert answer.get("InvokedRoutedResourceArn") == endpoint_arn, (
        "the response does not name the router's only destination as the one that served it")
    assert answer.get("InvokedProductionVariant") == "AllTraffic", (
        f"expected variant AllTraffic to serve, got {answer.get('InvokedProductionVariant')!r}")

    _delete_router_and_wait(sm, router, _left(ctx, _GONE_WAIT_S))
    after = sm.describe_endpoint(EndpointName=endpoint)
    assert after["EndpointStatus"] == "InService", (
        f"deleting the router changed its destination endpoint to {after['EndpointStatus']!r}")
    direct = ctx.client("sagemaker-runtime").invoke_endpoint(
        EndpointName=endpoint, Body=json.dumps({"values": [3]}).encode("utf-8"),
        ContentType="application/json", Accept="application/json",
    )
    still = json.loads(direct["Body"].read())
    assert still == {"scaled": [21]}, (
        f"the endpoint stopped serving after its router was deleted: got {still!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
