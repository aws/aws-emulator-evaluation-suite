"""inference-router-update-replaces-every-routing-target."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inference-router-update-replaces-every-routing-target"
GROUP = "state-machine"
SERVICES = ["sagemaker"]

_ENDPOINT_WAIT_S = 1200.0
_GONE_WAIT_S = 600.0
_ROUTER_WAIT_S = 600.0


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(60.0, min(cap_s, left - 120.0))


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-irupd-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-irupd-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sagemaker.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:GetAuthorizationToken",
                    "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchCheckLayerAvailability",
                ],
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="model-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="model-access"), "NoSuchEntity"
        )
    )
    return arn


def _create_model(sm, name: str, image: str, data_url: str, role_arn: str) -> None:
    """CreateModel, retried while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            sm.create_model(
                ModelName=name,
                ExecutionRoleArn=role_arn,
                PrimaryContainer={"Image": image, "ModelDataUrl": data_url, "Mode": "MultiModel"},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _delete_endpoints(sm, names: list[str], budget_s: float) -> None:
    """Delete every endpoint first, then wait for all of them, so the waits overlap."""
    pending = []
    for name in names:
        try:
            sm.delete_endpoint(EndpointName=name)
        except ClientError as exc:
            if exc.response["Error"]["Message"] != f'Could not find endpoint "{name}".':
                raise
            continue
        pending.append(name)

    def gone(name: str) -> bool:
        try:
            sm.describe_endpoint(EndpointName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationException":
                return True
            raise
        return False

    for name in pending:
        _poll(lambda n=name: gone(n), bool, budget_s, f"deleting endpoint {name}")


def _assert_refusal(code: str, message: str, want: tuple[str, str, str], router: str, what: str):
    """A refusal graded by its code and its message's fixed text, the router's own name between."""
    want_code, prefix, suffix = want
    assert code == want_code, f"{what} gave code {code!r}: {message!r}"
    assert message.startswith(prefix) and message.endswith(suffix), (
        f"{what} gave a message of another form: {message!r}"
    )
    named = message[len(prefix) : -len(suffix)]
    assert named == router, f"{what} named another router: {named!r}"


# The built-in k-NN algorithm image serves in multi-model mode without loading any model at
# startup, so an endpoint reaches InService with an empty model prefix.
_KNN_REGISTRY = {
    "us-east-1": "382416733822",
    "us-east-2": "404615174143",
    "us-west-1": "632365934929",
    "us-west-2": "174872318107",
    "eu-west-1": "438346466558",
    "eu-central-1": "664544806723",
    "ap-northeast-1": "351501993468",
    "ap-northeast-2": "835164637446",
    "ap-southeast-1": "475088953585",
    "ap-southeast-2": "712309505854",
}


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateInferenceRouter replaces all routing targets: a target kept by name holds only its new
    destination, a dropped one is gone and an added one appears; the router is gone after delete.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/inference-router.html
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _bucket(ctx, s3)
    role_arn = _role(ctx, iam, bucket)

    model = ctx.unique_name("sim2real-irupd-model-")
    image = f"{_KNN_REGISTRY[ctx.region]}.dkr.ecr.{ctx.region}.amazonaws.com/knn:1"
    _create_model(sm, model, image, f"s3://{bucket}/models/", role_arn)
    ctx.on_cleanup(_teardown(lambda: sm.delete_model(ModelName=model), "ValidationException"))

    config = ctx.unique_name("sim2real-irupd-cfg-")
    sm.create_endpoint_config(
        EndpointConfigName=config,
        ProductionVariants=[
            {
                "VariantName": "AllTraffic",
                "ModelName": model,
                "InstanceType": "ml.c5.large",
                "InitialInstanceCount": 1,
            }
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: sm.delete_endpoint_config(EndpointConfigName=config), "ValidationException")
    )

    # Two endpoints from one configuration, so a routing target can change its destination.
    endpoints = [ctx.unique_name("sim2real-irupd-ep-a-"), ctx.unique_name("sim2real-irupd-ep-b-")]
    created_endpoints: list[str] = []
    ctx.on_cleanup(lambda: _delete_endpoints(sm, created_endpoints, _GONE_WAIT_S))
    for name in endpoints:
        sm.create_endpoint(
            EndpointName=name, EndpointConfigName=config, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
        created_endpoints.append(name)

    arns = []
    for name in endpoints:
        described = _poll(
            lambda n=name: sm.describe_endpoint(EndpointName=n),
            lambda d: d["EndpointStatus"] in ("InService", "Failed"),
            _budget(ctx, _ENDPOINT_WAIT_S),
            f"endpoint {name}",
        )
        assert described["EndpointStatus"] == "InService", (
            f"endpoint ended {described['EndpointStatus']!r}: {described.get('FailureReason')!r}"
        )
        arn = described["EndpointArn"]
        shape = rf"arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:endpoint/{re.escape(name)}"
        assert re.fullmatch(shape, arn, re.IGNORECASE), f"EndpointArn has the wrong shape: {arn!r}"
        arns.append(arn)
    arn_a, arn_b = arns

    router = ctx.unique_name("sim2real-irupd-rt-")
    first = [
        {"Name": "kept-model", "Destinations": [{"ResourceArn": arn_a}]},
        {"Name": "dropped-model", "Destinations": [{"ResourceArn": arn_a}]},
    ]
    created = sm.create_inference_router(
        InferenceRouterName=router, RoutingTargets=first, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda: _delete_router(sm, router, _GONE_WAIT_S))
    router_arn = created["InferenceRouterArn"]
    expected_arn = re.compile(
        rf"arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:inference-router/{router}"
    )
    assert expected_arn.fullmatch(router_arn), f"InferenceRouterArn has the wrong shape: {router_arn!r}"

    ready = _settle(sm, router, ctx)
    assert ready["Status"] == "InService", f"router ended {ready['Status']!r}: {ready.get('StatusReason')!r}"
    assert _layout(ready) == {"kept-model": [arn_a], "dropped-model": [arn_a]}, (
        f"created router has {_layout(ready)!r}"
    )

    code, message = _refusal(
        lambda: sm.create_inference_router(InferenceRouterName=router, RoutingTargets=first)
    )
    _assert_refusal(
        code,
        message,
        ("ResourceAlreadyExists", "An inference router named ", " already exists."),
        router,
        "creating a second router with the same name",
    )

    # The kept name moves to the other endpoint, one name is dropped and one is added.
    replacement = [
        {"Name": "kept-model", "Destinations": [{"ResourceArn": arn_b}]},
        {"Name": "added-model", "Destinations": [{"ResourceArn": arn_a}]},
    ]
    updated = sm.update_inference_router(InferenceRouterName=router, RoutingTargets=replacement)
    assert updated["InferenceRouterArn"] == router_arn, (
        f"UpdateInferenceRouter returned {updated['InferenceRouterArn']!r}, not the router's ARN"
    )
    settled = _settle(sm, router, ctx)
    assert settled["Status"] == "InService", (
        f"updated router ended {settled['Status']!r}: {settled.get('StatusReason')!r}"
    )
    layout = _layout(settled)
    assert layout == {"kept-model": [arn_b], "added-model": [arn_a]}, (
        f"after the update the router has {layout!r}; the update must replace every routing target"
    )
    preferences = {t["Name"]: t.get("RoutingPreference") for t in settled["RoutingTargets"]}
    assert preferences == {"kept-model": "LocalRegionFirst", "added-model": "LocalRegionFirst"}, (
        f"routing targets sent without a preference read back {preferences!r}"
    )
    assert settled["InferenceRouterArn"] == router_arn, f"describe ARN {settled['InferenceRouterArn']!r}"

    listed = {r["InferenceRouterName"]: r["InferenceRouterArn"] for page in _pages(sm) for r in page["InferenceRouters"]}
    assert listed.get(router) == router_arn, f"ListInferenceRouters gave {listed.get(router)!r} for the router"

    sm.delete_inference_router(InferenceRouterName=router)
    _poll(lambda: _router_gone(sm, router), bool, _budget(ctx, _GONE_WAIT_S), f"deleting router {router}")
    code, message = _refusal(lambda: sm.describe_inference_router(InferenceRouterName=router))
    _assert_refusal(
        code,
        message,
        ("ResourceNotFound", "No inference router named ", " exists."),
        router,
        "describing the deleted router",
    )
    listed = {r["InferenceRouterName"] for page in _pages(sm) for r in page["InferenceRouters"]}
    assert router not in listed, "ListInferenceRouters still lists the deleted router"


def _layout(router: dict) -> dict:
    """Routing target name to its destination ARNs, in the order given."""
    return {t["Name"]: [d["ResourceArn"] for d in t["Destinations"]] for t in router["RoutingTargets"]}


def _settle(sm, name: str, ctx) -> dict:
    return _poll(
        lambda: sm.describe_inference_router(InferenceRouterName=name),
        lambda d: d["Status"] in ("InService", "Failed"),
        _budget(ctx, _ROUTER_WAIT_S),
        f"router {name}",
    )


def _router_gone(sm, name: str) -> bool:
    try:
        sm.describe_inference_router(InferenceRouterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return True
        raise
    return False


def _pages(sm):
    kwargs = {}
    while True:
        page = sm.list_inference_routers(**kwargs)
        yield page
        if not page.get("NextToken"):
            return
        kwargs = {"NextToken": page["NextToken"]}


def _delete_router(sm, name: str, budget_s: float) -> None:
    try:
        sm.delete_inference_router(InferenceRouterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    _poll(lambda: _router_gone(sm, name), bool, budget_s, f"deleting router {name}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
