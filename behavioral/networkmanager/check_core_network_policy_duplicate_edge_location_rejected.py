"""core-network-policy-duplicate-edge-location-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "core-network-policy-duplicate-edge-location-rejected"
GROUP = "core-network-policy"
SERVICES = ["networkmanager"]

_NF = "ResourceNotFoundException"
_EDGES = "$.core-network-configuration.edge-locations"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what: str):
    """Poll ``read`` every 2 s until ``done`` holds for its value; raise with the last value."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(420.0, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _state(nm, cn_id: str) -> str:
    try:
        return nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NF:
            return "GONE"
        raise


def _policy(region: str, edges: int) -> str:
    """A one-segment policy listing ``region`` as an edge location ``edges`` times."""
    return json.dumps({
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": ["64600-64610"],
            "edge-locations": [{"location": region} for _ in range(edges)],
        },
        "segments": [{"name": "offices", "require-attachment-acceptance": False}],
    })


def _versions(nm, cn_id: str) -> list:
    return sorted(
        v["PolicyVersionId"]
        for page in nm.get_paginator("list_core_network_policy_versions").paginate(
            CoreNetworkId=cn_id)
        for v in page["CoreNetworkPolicyVersions"]
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A core network has at most one edge per Region: a policy naming the Region twice is refused
    with CoreNetworkPolicyException LOCATION_ALREADY_USED and stores no version; one edge is kept.

    Reference: https://docs.aws.amazon.com/network-manager/latest/cloudwan/cloudwan-quotas.html
    """
    nm = ctx.client("networkmanager")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-nm-edgedup-"), Tags=tag
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), _NF))

    cn_id = nm.create_core_network(GlobalNetworkId=gn_id, Tags=tag)["CoreNetwork"]["CoreNetworkId"]

    def drop() -> None:
        if _state(nm, cn_id) != "GONE":
            nm.delete_core_network(CoreNetworkId=cn_id)
        _poll(ctx, lambda: _state(nm, cn_id), lambda s: s == "GONE", "core network deletion")

    ctx.on_cleanup(_teardown(drop, _NF))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", cn_id), f"core network id {cn_id!r}"
    _poll(ctx, lambda: _state(nm, cn_id), lambda s: s == "AVAILABLE", "core network AVAILABLE")

    try:
        put = nm.put_core_network_policy(CoreNetworkId=cn_id, PolicyDocument=_policy(ctx.region, 2))
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == ("CoreNetworkPolicyException", "Incorrect policy."), (
            f"a policy naming the Region twice was refused with {got!r}"
        )
        want = [{
            "ErrorCode": "LOCATION_ALREADY_USED",
            "Message": f"{_EDGES}[1].location: already used at {_EDGES}[0].location",
            "Path": f"{_EDGES}[1].location",
        }]
        assert exc.response.get("Errors") == want, (
            f"policy errors {exc.response.get('Errors')!r}, expected {want!r}"
        )
    else:
        raise AssertionError(f"a policy naming the Region twice was accepted: {put!r}")
    stored = _versions(nm, cn_id)
    assert stored == [], f"the refused policy left versions {stored!r}"

    accepted = nm.put_core_network_policy(CoreNetworkId=cn_id,
                                          PolicyDocument=_policy(ctx.region, 1))["CoreNetworkPolicy"]
    assert accepted["PolicyVersionId"] == 1, (
        f"the one-edge policy became version {accepted['PolicyVersionId']!r}, expected 1"
    )
    stored = _poll(ctx, lambda: _versions(nm, cn_id), lambda v: v == [1],
                   "the one-edge policy is listed as version 1")
    assert stored == [1], f"policy versions {stored!r}"
    latest = json.loads(nm.get_core_network_policy(CoreNetworkId=cn_id, Alias="LATEST")[
        "CoreNetworkPolicy"]["PolicyDocument"])
    edges = latest["core-network-configuration"]["edge-locations"]
    assert edges == [{"location": ctx.region}], f"stored edge locations {edges!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
