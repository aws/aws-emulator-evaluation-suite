"""workspaces-pool-id-without-its-resource-type-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workspaces-pool-id-without-its-resource-type-rejected"
GROUP = "scalable-targets"
SERVICES = ["application-autoscaling"]

_NS = "workspaces"
_DIM = "workspaces:workspacespool:DesiredUserSessions"


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the registration to be refused, but it returned {result!r}")


def _listed(aas, resource_id: str) -> list:
    out = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(
            ServiceNamespace=_NS, ResourceIds=[resource_id]):
        out.extend(t["ResourceId"] for t in page["ScalableTargets"])
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterScalableTarget refuses a WorkSpaces pool id sent without its workspacespool/ resource
    type as an invalid pool id, and the refusal lists no target under either id form.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_RegisterScalableTarget.html
    """
    aas = ctx.client("application-autoscaling")
    pool_id = f"wspool-{uuid.uuid4().hex[:9]}"
    typed_id = f"workspacespool/{pool_id}"

    # The namespace is served: a listing scoped to the typed id answers, holding nothing yet.
    before = _listed(aas, typed_id)
    assert before == [], f"a pool id never registered already lists targets {before!r}"

    refused = _refusal(lambda: aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=pool_id, ScalableDimension=_DIM,
        MinCapacity=1, MaxCapacity=2))
    assert refused == ("ValidationException", (
        f"Validation failed for resource: {pool_id}, scalable dimension: {_DIM}. "
        "Reason: Invalid WorkSpaces pool ID")), (
        f"registering the bare pool id answered {refused!r}")

    for resource_id in (pool_id, typed_id):
        listed = _listed(aas, resource_id)
        assert listed == [], (
            f"a refused registration left {listed!r} listed under the workspaces namespace")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
