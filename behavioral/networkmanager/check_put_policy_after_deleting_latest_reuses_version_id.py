"""put-policy-after-deleting-latest-reuses-version-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-policy-after-deleting-latest-reuses-version-id"
GROUP = "core-network-policy"
SERVICES = ["networkmanager"]


def _refused(call):
    """HTTP status, Error and full body of a refused call; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"], exc.response
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _await(ctx, read, done, what, limit_s=900.0):
    """Re-read until ``done`` holds; raise naming ``what`` and the last value once time runs out."""
    left = ctx.time_left()
    left = limit_s if left is None else left
    stop = time.monotonic() + max(5.0, min(limit_s, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _policy(region, segment):
    """A one-edge, one-segment core network policy document."""
    return json.dumps(
        {
            "version": "2021.12",
            "core-network-configuration": {
                "asn-ranges": ["64740-64750"],
                "edge-locations": [{"location": region}],
            },
            "segments": [{"name": segment}],
        }
    )


def _core_state(nm, cn_id):
    """The core network's State, or None once it no longer exists."""
    try:
        return nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _change_sets(nm, cn_id):
    """Policy version id -> change set state, for every version the core network lists."""
    listing = nm.list_core_network_policy_versions(CoreNetworkId=cn_id)["CoreNetworkPolicyVersions"]
    return {v["PolicyVersionId"]: v["ChangeSetState"] for v in listing}


def _retire_core_network(ctx, nm, cn_id):
    """Let a running deployment settle, delete the core network and wait until no read finds it."""
    _await(ctx, lambda: _core_state(nm, cn_id), lambda s: s in (None, "AVAILABLE"), "core network settling", 1500.0)
    try:
        nm.delete_core_network(CoreNetworkId=cn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await(ctx, lambda: _core_state(nm, cn_id), lambda s: s is None, "core network removal", 1500.0)


def _retire_global_network(ctx, nm, gn_id):
    """Delete the global network once its core network is gone, then wait for it to disappear."""
    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await(
        ctx,
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
        lambda found: not found or found[0]["State"] == "DELETED",
        "global network removal",
        300.0,
    )


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting the LATEST version makes a put naming it as LatestVersionId fail, and the next put
    numbers from the remaining LATEST, so it takes the deleted version's id with the new content.

    Reference: https://docs.aws.amazon.com/network-manager/latest/cloudwan/cloudwan-create-policy-version.html
    Reference: https://docs.aws.amazon.com/network-manager/latest/cloudwan/cloudwan-policy-version-delete.html
    """
    nm = ctx.client("networkmanager")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    gn_id = nm.create_global_network(Description=ctx.unique_name("sim2real-gn-"), Tags=labels)["GlobalNetwork"][
        "GlobalNetworkId"
    ]
    ctx.on_cleanup(lambda g=gn_id: _retire_global_network(ctx, nm, g))
    assert re.fullmatch(r"global-network-[0-9a-f]+", gn_id), (
        f"the new global network id ({len(gn_id)} chars) is not global-network- followed by hex"
    )
    _await(
        ctx,
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
        "global network becoming AVAILABLE",
        180.0,
    )

    cn_id = nm.create_core_network(GlobalNetworkId=gn_id, Description=ctx.unique_name("sim2real-cn-"), Tags=labels)[
        "CoreNetwork"
    ]["CoreNetworkId"]
    ctx.on_cleanup(lambda c=cn_id: _retire_core_network(ctx, nm, c))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", cn_id), (
        f"the new core network id ({len(cn_id)} chars) is not core-network- followed by 8 to 17 hex digits"
    )
    _await(ctx, lambda: _core_state(nm, cn_id), lambda s: s == "AVAILABLE", "core network becoming AVAILABLE", 600.0)

    base = nm.put_core_network_policy(CoreNetworkId=cn_id, PolicyDocument=_policy(ctx.region, "base"))[
        "CoreNetworkPolicy"
    ]["PolicyVersionId"]
    assert isinstance(base, int) and base >= 1, f"the first put returned version id {base!r}, expected a positive integer"
    _await(ctx, lambda: _change_sets(nm, cn_id), lambda m: m.get(base) == "READY_TO_EXECUTE", "first version ready", 300.0)
    discarded = nm.put_core_network_policy(
        CoreNetworkId=cn_id, PolicyDocument=_policy(ctx.region, "discarded"), LatestVersionId=base
    )["CoreNetworkPolicy"]["PolicyVersionId"]
    assert discarded == base + 1, f"the second put created version {discarded!r}, expected {base + 1}"
    _await(
        ctx,
        lambda: _change_sets(nm, cn_id),
        lambda m: m.get(discarded) == "READY_TO_EXECUTE",
        "second version ready",
        300.0,
    )
    nm.delete_core_network_policy_version(CoreNetworkId=cn_id, PolicyVersionId=discarded)

    stale = "Invalid input. Invalid latest version ID."
    status, error, body = _refused(
        lambda: nm.put_core_network_policy(
            CoreNetworkId=cn_id, PolicyDocument=_policy(ctx.region, "successor"), LatestVersionId=discarded
        )
    )
    assert status == 400, f"a put naming deleted version {discarded} as latest answered HTTP {status!r}"
    assert (error["Code"], error["Message"]) == ("ValidationException", stale), (
        f"a put naming deleted version {discarded} as latest was refused with {error!r}"
    )
    assert body.get("Fields") == [{"Name": "latestVersionId", "Message": stale}], (
        f"the refusal named fields {body.get('Fields')!r}, expected latestVersionId"
    )
    remaining = _change_sets(nm, cn_id)
    assert remaining == {base: "READY_TO_EXECUTE"}, f"after the refused put the versions read {remaining!r}"

    successor = nm.put_core_network_policy(
        CoreNetworkId=cn_id, PolicyDocument=_policy(ctx.region, "successor"), LatestVersionId=base
    )["CoreNetworkPolicy"]["PolicyVersionId"]
    assert successor == discarded, (
        f"the put after deleting version {discarded} created version {successor!r}, expected {discarded} again"
    )
    _await(
        ctx,
        lambda: _change_sets(nm, cn_id),
        lambda m: m == {base: "READY_TO_EXECUTE", successor: "READY_TO_EXECUTE"},
        "the new version becoming ready beside the first",
        300.0,
    )
    latest = nm.get_core_network_policy(CoreNetworkId=cn_id, Alias="LATEST")["CoreNetworkPolicy"]
    assert latest["PolicyVersionId"] == successor, f"LATEST is version {latest['PolicyVersionId']!r}, expected {successor}"
    by_id = nm.get_core_network_policy(CoreNetworkId=cn_id, PolicyVersionId=successor)["CoreNetworkPolicy"]
    segments = [s["name"] for s in json.loads(by_id["PolicyDocument"])["segments"]]
    assert segments == ["successor"], f"version {successor} holds segments {segments!r}, expected ['successor']"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
