"""inference-router-repeated-destination-in-one-target-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inference-router-repeated-destination-in-one-target-rejected"
GROUP = "validation"
SERVICES = ["sagemaker"]

_ROUTER_WAIT_S = 600.0


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateInferenceRouter refuses a routing target that lists the same destination twice and
    creates nothing, while the same request listing that destination once creates the router.
    """
    sm = ctx.client("sagemaker")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    # An endpoint name in the caller's own account that no endpoint holds; the router accepts it.
    absent = ctx.unique_name("sim2real-behav-smir-noep-")
    dest = f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:endpoint/{absent}"
    router = ctx.unique_name("sim2real-behav-smir-dup-")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    def create(destinations):
        return sm.create_inference_router(
            InferenceRouterName=router,
            RoutingTargets=[{"Name": "scorer", "Destinations": destinations}],
            Tags=tags_,
        )

    ctx.on_cleanup(lambda: _delete_router_and_wait(sm, router, _ROUTER_WAIT_S))
    code, message = _error(lambda: create([{"ResourceArn": dest}, {"ResourceArn": dest}]))
    assert code == "ValidationException", f"expected ValidationException, got {code!r}"
    # The refusal names the repeated destination ARN between fixed wording; the wording is graded.
    head = "Routing target scorer lists the destination "
    tail = " more than once. Each destination may appear at most once within a routing target."
    assert message.startswith(head) and message.endswith(tail), (
        f"expected the repeated-destination refusal wording, got {message!r}")
    assert len(message) > len(head) + len(tail), "the refusal names no destination"

    absent_code, _ = _error(lambda: sm.describe_inference_router(InferenceRouterName=router))
    assert absent_code == "ResourceNotFound", (
        f"the refused create left a router behind: describe answered {absent_code!r}")

    arn = create([{"ResourceArn": dest}])["InferenceRouterArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:inference-router/"
        rf"{re.escape(router)}", arn
    ), (
        f"CreateInferenceRouter returned an ARN of an unexpected shape: {arn!r}")
    desc = sm.describe_inference_router(InferenceRouterName=router)
    listed = [d["ResourceArn"] for d in desc["RoutingTargets"][0]["Destinations"]]
    assert listed == [dest], f"expected the one destination it was created with, got {len(listed)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
