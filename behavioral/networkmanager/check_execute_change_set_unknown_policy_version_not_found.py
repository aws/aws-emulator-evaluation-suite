"""execute-change-set-unknown-policy-version-not-found."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-change-set-unknown-policy-version-not-found"
GROUP = "change-sets"
SERVICES = ["networkmanager"]

_EXECUTION_BUDGET_S = 1200


def _refusal(fn):
    """The status code and the Error and ResourceId of a refused call; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        resp = exc.response
        return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Error"], resp.get("ResourceId")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _poll(read, accept, limit_s):
    """Read until ``accept`` holds, for at most ``limit_s`` seconds."""
    stop = time.monotonic() + limit_s
    pause = 2.0
    seen = read()
    while not accept(seen):
        if time.monotonic() > stop:
            raise AssertionError(f"condition not reached in {limit_s}s; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        seen = read()
    return seen


def _policy_document(region, segment):
    return json.dumps(
        {
            "version": "2021.12",
            "core-network-configuration": {
                "asn-ranges": ["65000-65100"],
                "edge-locations": [{"location": region}],
            },
            "segments": [{"name": segment, "require-attachment-acceptance": False}],
        }
    )


def _remove_global_network(nm, gn_id):
    """Delete the global network once its core network is gone; not-found means it already is."""
    for attempt in range(10):
        try:
            nm.delete_global_network(GlobalNetworkId=gn_id)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(60, 5 * 2**attempt))
            continue
        _poll(
            lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
            lambda found: found == [],
            300,
        )
        return


def _remove_core_network(nm, cn_id):
    """Wait out any running change set, delete the core network and wait until it is gone."""

    def state():
        try:
            return nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    current = _poll(state, lambda s: s in ("AVAILABLE", "DELETING", "GONE"), 1200)
    if current == "AVAILABLE":
        try:
            nm.delete_core_network(CoreNetworkId=cn_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll(state, lambda s: s == "GONE", 1200)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Executing a policy version a core network never had is refused 404 ResourceNotFoundException
    and changes nothing, while the same call naming the version that exists deploys it as LIVE.
    """
    nm = ctx.client("networkmanager")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    gn_id = nm.create_global_network(Description=ctx.unique_name("sim2real-gn-"), Tags=tag)["GlobalNetwork"][
        "GlobalNetworkId"
    ]
    ctx.on_cleanup(lambda: _remove_global_network(nm, gn_id))
    _poll(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
        min(120, ctx.time_left()),
    )
    cn_id = nm.create_core_network(GlobalNetworkId=gn_id, Description=ctx.unique_name("sim2real-cn-"), Tags=tag)[
        "CoreNetwork"
    ]["CoreNetworkId"]
    ctx.on_cleanup(lambda: _remove_core_network(nm, cn_id))
    _poll(lambda: nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]["State"], lambda s: s == "AVAILABLE", min(300, ctx.time_left()))

    version = nm.put_core_network_policy(CoreNetworkId=cn_id, PolicyDocument=_policy_document(ctx.region, "edge"))[
        "CoreNetworkPolicy"
    ]["PolicyVersionId"]

    def change_set_state(v):
        return nm.get_core_network_policy(CoreNetworkId=cn_id, PolicyVersionId=v)["CoreNetworkPolicy"]["ChangeSetState"]

    _poll(lambda: change_set_state(version), lambda s: s == "READY_TO_EXECUTE", min(180, ctx.time_left()))

    unknown = version + 40
    status, error, resource_id = _refusal(
        lambda: nm.execute_core_network_change_set(CoreNetworkId=cn_id, PolicyVersionId=unknown)
    )
    assert status == 404, f"executing unknown version {unknown} answered HTTP {status!r}, expected 404"
    assert error["Code"] == "ResourceNotFoundException", (
        f"executing unknown version {unknown} was refused with {error['Code']!r}, expected ResourceNotFoundException"
    )
    assert error["Message"] == "Resource not found.", (
        f"executing unknown version {unknown} was refused with message {error['Message']!r}"
    )
    assert resource_id == "Policy version not found", (
        f"the refusal named ResourceId {resource_id!r}, expected 'Policy version not found'"
    )

    listed = [
        v["PolicyVersionId"]
        for page in nm.get_paginator("list_core_network_policy_versions").paginate(CoreNetworkId=cn_id)
        for v in page["CoreNetworkPolicyVersions"]
    ]
    assert listed == [version], f"policy versions after the refusal are {listed!r}, expected only [{version}]"
    after_refusal = change_set_state(version)
    assert after_refusal == "READY_TO_EXECUTE", (
        f"the existing version moved to {after_refusal!r} after the refused execution, expected READY_TO_EXECUTE"
    )

    nm.execute_core_network_change_set(CoreNetworkId=cn_id, PolicyVersionId=version)
    final = _poll(
        lambda: change_set_state(version),
        lambda s: s in ("EXECUTION_SUCCEEDED", "FAILED_EXECUTION"),
        min(_EXECUTION_BUDGET_S, ctx.time_left()),
    )
    assert final == "EXECUTION_SUCCEEDED", f"executing version {version} ended {final!r}, expected EXECUTION_SUCCEEDED"
    live = _poll(
        lambda: nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"],
        lambda c: c["State"] == "AVAILABLE" and bool(c.get("Segments")),
        min(300, ctx.time_left()),
    )
    segments = [s["Name"] for s in live.get("Segments", [])]
    assert segments == ["edge"], f"the core network serves segments {segments!r} after execution, expected ['edge']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
