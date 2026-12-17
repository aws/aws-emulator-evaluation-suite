"""put-core-network-policy-repeated-client-token-adds-no-version."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-core-network-policy-repeated-client-token-adds-no-version"
GROUP = "core-network-policy"
SERVICES = ["networkmanager"]


def _until(read, done, *, budget_s: float = 300.0, step_s: float = 2.0):
    """Repeat ``read`` until ``done`` accepts its answer; raise naming the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no settled answer within {budget_s}s; last answer {value!r}")
        time.sleep(step_s)


def _drop_network(nm, gn_id) -> None:
    """Delete the global network and wait until DescribeGlobalNetworks no longer returns it."""
    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
        lambda found: found == [], budget_s=600.0,
    )


def _core_gone(nm, cn_id) -> bool:
    try:
        nm.get_core_network(CoreNetworkId=cn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_core(nm, cn_id) -> None:
    """Delete the core network and wait until GetCoreNetwork answers not found."""
    try:
        nm.delete_core_network(CoreNetworkId=cn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _core_gone(nm, cn_id), bool, budget_s=900.0, step_s=2.0)


def _document(region: str, segment: str) -> str:
    return json.dumps({
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": ["64600-64700"],
            "edge-locations": [{"location": region}],
        },
        "segments": [{"name": segment, "require-attachment-acceptance": True}],
    })


def _versions(nm, cn_id) -> dict:
    found = {}
    kwargs = {"CoreNetworkId": cn_id}
    while True:
        page = nm.list_core_network_policy_versions(**kwargs)
        for v in page.get("CoreNetworkPolicyVersions", []):
            found[v["PolicyVersionId"]] = v
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _change_set_state(nm, cn_id, version):
    return nm.get_core_network_policy(
        CoreNetworkId=cn_id, PolicyVersionId=version
    )["CoreNetworkPolicy"]["ChangeSetState"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Resending PutCoreNetworkPolicy with the same client token and document returns the same
    policy version and adds none; the same document under a new token adds the next version.
    """
    nm = ctx.client("networkmanager")
    label = ctx.unique_name("sim2real-cnpol-")
    gn_id = nm.create_global_network(
        Description=label, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(lambda g=gn_id: _drop_network(nm, g))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"
    _until(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
    )

    cn_id = nm.create_core_network(
        GlobalNetworkId=gn_id, Description=label, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CoreNetwork"]["CoreNetworkId"]
    ctx.on_cleanup(lambda c=cn_id: _drop_core(nm, c))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", cn_id), f"core network id {cn_id!r}"
    _until(
        lambda: nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]["State"],
        lambda s: s == "AVAILABLE", budget_s=600.0,
    )

    document = _document(ctx.region, "tokenseg")
    token = str(uuid.uuid4())
    first = nm.put_core_network_policy(
        CoreNetworkId=cn_id, PolicyDocument=document, Description=f"{label}-a", ClientToken=token
    )["CoreNetworkPolicy"]
    version = first["PolicyVersionId"]
    assert version == 1, f"the first put on a core network with no policy returned version {version!r}"

    again = nm.put_core_network_policy(
        CoreNetworkId=cn_id, PolicyDocument=document, Description=f"{label}-a", ClientToken=token
    )["CoreNetworkPolicy"]
    assert again["PolicyVersionId"] == version, (
        f"the resent put returned version {again['PolicyVersionId']!r}, expected the first's {version!r}"
    )
    assert again["Description"] == f"{label}-a", f"resent put description {again['Description']!r}"

    _until(lambda: _change_set_state(nm, cn_id, version), lambda s: s == "READY_TO_EXECUTE", budget_s=600.0)
    listed = _versions(nm, cn_id)
    assert sorted(listed) == [version], (
        f"after two puts with one token the core network lists versions {sorted(listed)!r}, "
        f"expected only {version!r}"
    )

    other = nm.put_core_network_policy(
        CoreNetworkId=cn_id, PolicyDocument=document, Description=f"{label}-a",
        ClientToken=str(uuid.uuid4()),
    )["CoreNetworkPolicy"]["PolicyVersionId"]
    assert other == version + 1, f"a put under a new token returned version {other!r}, expected {version + 1!r}"
    _until(lambda: _change_set_state(nm, cn_id, other), lambda s: s == "READY_TO_EXECUTE", budget_s=600.0)
    listed = _versions(nm, cn_id)
    assert sorted(listed) == [version, other], (
        f"after the new-token put the core network lists versions {sorted(listed)!r}, "
        f"expected {[version, other]!r}"
    )
    assert listed[other]["Alias"] == "LATEST", f"the newest version's alias is {listed[other].get('Alias')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
