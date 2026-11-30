"""execute-change-set-while-core-network-updating-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-change-set-while-core-network-updating-rejected"
GROUP = "change-sets"
SERVICES = ["networkmanager"]

_DEPLOY_BUDGET_S = 1200


def _rejection(fn):
    """HTTP status and Error of a refused call, plus its Fields; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        body = exc.response
        return body["ResponseMetadata"]["HTTPStatusCode"], body["Error"], body.get("Fields")
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _wait_for(read, satisfied, seconds):
    """Re-read with a growing pause until ``satisfied`` holds or ``seconds`` pass."""
    give_up = time.monotonic() + seconds
    delay = 2.0
    value = read()
    while not satisfied(value):
        if time.monotonic() > give_up:
            raise AssertionError(f"gave up after {seconds}s; last value {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)
        value = read()
    return value


def _document(region, segment_names):
    return json.dumps(
        {
            "version": "2021.12",
            "core-network-configuration": {
                "asn-ranges": ["64600-64700"],
                "edge-locations": [{"location": region}],
            },
            "segments": [{"name": n, "require-attachment-acceptance": False} for n in segment_names],
        }
    )


def _core_network_state(nm, cn_id):
    try:
        return nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _live_version(nm, cn_id):
    """The LIVE policy version, or None while the alias does not resolve yet."""
    try:
        return nm.get_core_network_policy(CoreNetworkId=cn_id, Alias="LIVE")["CoreNetworkPolicy"]["PolicyVersionId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationException":
            return None
        raise


def _drop_core_network(nm, cn_id):
    """Let any deployment finish, then delete the core network and wait for it to disappear."""
    seen = _wait_for(lambda: _core_network_state(nm, cn_id), lambda s: s in ("AVAILABLE", "DELETING", "ABSENT"), 1200)
    if seen == "AVAILABLE":
        try:
            nm.delete_core_network(CoreNetworkId=cn_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait_for(lambda: _core_network_state(nm, cn_id), lambda s: s == "ABSENT", 1200)


def _drop_global_network(nm, gn_id):
    """Delete the global network after its core network is gone and wait until no read finds it."""
    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"], lambda g: g == [], 300)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While one change set deploys, executing another ready version is refused with
    ValidationException 'Core network state is invalid.', and the deploying version becomes LIVE.
    """
    nm = ctx.client("networkmanager")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    gn_id = nm.create_global_network(Description=ctx.unique_name("sim2real-gn-"), Tags=labels)["GlobalNetwork"][
        "GlobalNetworkId"
    ]
    ctx.on_cleanup(lambda: _drop_global_network(nm, gn_id))
    _wait_for(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
        min(120, ctx.time_left()),
    )
    cn_id = nm.create_core_network(GlobalNetworkId=gn_id, Description=ctx.unique_name("sim2real-cn-"), Tags=labels)[
        "CoreNetwork"
    ]["CoreNetworkId"]
    ctx.on_cleanup(lambda: _drop_core_network(nm, cn_id))
    _wait_for(lambda: _core_network_state(nm, cn_id), lambda s: s == "AVAILABLE", min(300, ctx.time_left()))

    def change_set(v):
        return nm.get_core_network_policy(CoreNetworkId=cn_id, PolicyVersionId=v)["CoreNetworkPolicy"]["ChangeSetState"]

    first = nm.put_core_network_policy(CoreNetworkId=cn_id, PolicyDocument=_document(ctx.region, ["north"]))[
        "CoreNetworkPolicy"
    ]["PolicyVersionId"]
    _wait_for(lambda: change_set(first), lambda s: s == "READY_TO_EXECUTE", min(180, ctx.time_left()))
    second = nm.put_core_network_policy(
        CoreNetworkId=cn_id, PolicyDocument=_document(ctx.region, ["north", "south"])
    )["CoreNetworkPolicy"]["PolicyVersionId"]
    _wait_for(lambda: change_set(second), lambda s: s == "READY_TO_EXECUTE", min(180, ctx.time_left()))
    both_ready = (change_set(first), change_set(second))
    assert both_ready == ("READY_TO_EXECUTE", "READY_TO_EXECUTE"), (
        f"before any execution the two versions read {both_ready!r}, expected both READY_TO_EXECUTE"
    )

    # Starting a deployment moves the core network out of AVAILABLE, so the next call meets it busy.
    nm.execute_core_network_change_set(CoreNetworkId=cn_id, PolicyVersionId=second)
    status, error, fields = _rejection(
        lambda: nm.execute_core_network_change_set(CoreNetworkId=cn_id, PolicyVersionId=first)
    )
    assert status == 400, f"executing version {first} during a deployment answered HTTP {status!r}, expected 400"
    assert error["Code"] == "ValidationException", (
        f"executing version {first} during a deployment was refused with {error['Code']!r}, expected ValidationException"
    )
    assert error["Message"] == "Core network state is invalid.", (
        f"executing version {first} during a deployment was refused with message {error['Message']!r}"
    )
    assert fields == [{"Name": "coreNetworkId", "Message": "Core network state is invalid."}], (
        f"the refusal listed fields {fields!r}, expected only coreNetworkId"
    )

    outcome = _wait_for(
        lambda: change_set(second),
        lambda s: s in ("EXECUTION_SUCCEEDED", "FAILED_EXECUTION"),
        min(_DEPLOY_BUDGET_S, ctx.time_left()),
    )
    assert outcome == "EXECUTION_SUCCEEDED", f"the deployed version {second} ended {outcome!r}"
    live = _wait_for(lambda: _live_version(nm, cn_id), lambda v: v is not None, min(120, ctx.time_left()))
    assert live == second, f"LIVE is version {live!r} after the deployment, expected the executed version {second}"
    superseded = change_set(first)
    assert superseded == "OUT_OF_DATE", (
        f"the refused version {first} reads {superseded!r} once {second} is LIVE, expected OUT_OF_DATE"
    )
    served = _wait_for(
        lambda: nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"],
        lambda c: c["State"] == "AVAILABLE" and bool(c.get("Segments")),
        min(300, ctx.time_left()),
    )
    names = sorted(s["Name"] for s in served["Segments"])
    assert names == ["north", "south"], f"the core network serves segments {names!r}, expected ['north', 'south']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
