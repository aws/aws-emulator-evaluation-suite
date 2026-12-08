"""put-attachment-routing-policy-label-unknown-attachment-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-attachment-routing-policy-label-unknown-attachment-rejected"
GROUP = "routing-labels"
SERVICES = ["networkmanager"]

# Well-formed per the AttachmentId pattern; no attachment can exist on a core network with no edge.
NEVER_CREATED_ATTACHMENT = "attachment-00000000000000000"
NOT_FOUND = ("ResourceNotFoundException", "Resource not found.")
# One hex digit short of the AttachmentId pattern, so it is malformed rather than unknown.
SHORT_ATTACHMENT = "attachment-0000000"
ID_PATTERN = "^attachment-([0-9a-f]{8,17})$"
MALFORMED = (
    "ValidationException",
    "1 validation error detected: Value at 'attachmentId' failed to satisfy constraint: "
    f"Member must satisfy regular expression pattern: {ID_PATTERN}",
)


def _bound(ctx, cap_s: float) -> float:
    """A wait bound: ``cap_s``, cut to what the runner leaves, never under 15 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 10.0))


def _until(read, done, limit_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {limit_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _network_states(nm, gn_id):
    """States DescribeGlobalNetworks reports for ``gn_id``; [] once it no longer exists."""
    try:
        found = nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [g["State"] for g in found]


def _core_state(nm, cn_id):
    """The core network's State, or None once GetCoreNetwork answers not found."""
    try:
        return nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_global_network(ctx, nm, gn_id):
    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _network_states(nm, gn_id), lambda s: s == [], _bound(ctx, 120),
           "global network gone")


def _remove_core_network(ctx, nm, cn_id):
    settled = _until(lambda: _core_state(nm, cn_id), lambda s: s not in ("CREATING", "PENDING"),
                     _bound(ctx, 120), "core network out of CREATING/PENDING")
    if settled is not None:
        try:
            nm.delete_core_network(CoreNetworkId=cn_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _until(lambda: _core_state(nm, cn_id), lambda s: s is None, _bound(ctx, 300),
           "core network gone")


def _edgeless_core_network(ctx, nm):
    """A core network whose only policy version is staged and never executed, so it has no edge."""
    label = ctx.unique_name("sim2real-edgeless-")
    gn_id = nm.create_global_network(
        Description=label, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["GlobalNetwork"]["GlobalNetworkId"]
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"
    ctx.on_cleanup(lambda g=gn_id: _remove_global_network(ctx, nm, g))
    _until(lambda: _network_states(nm, gn_id), lambda s: s == ["AVAILABLE"], _bound(ctx, 120),
           "global network AVAILABLE")

    cn_id = nm.create_core_network(
        GlobalNetworkId=gn_id, Description=label, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CoreNetwork"]["CoreNetworkId"]
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", cn_id), f"core network id {cn_id!r}"
    ctx.on_cleanup(lambda c=cn_id: _remove_core_network(ctx, nm, c))
    _until(lambda: _core_state(nm, cn_id), lambda s: s == "AVAILABLE", _bound(ctx, 180),
           "core network AVAILABLE")

    document = {
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": ["64512-64555"],
            "edge-locations": [{"location": ctx.region}],
        },
        "segments": [{"name": "staged"}],
    }
    staged = nm.put_core_network_policy(CoreNetworkId=cn_id, PolicyDocument=json.dumps(document))
    version = staged["CoreNetworkPolicy"]["PolicyVersionId"]
    assert version == 1, f"the first policy version id was {version!r}, expected 1"
    state = _until(
        lambda: nm.get_core_network_policy(CoreNetworkId=cn_id, PolicyVersionId=version)[
            "CoreNetworkPolicy"]["ChangeSetState"],
        lambda s: s in ("READY_TO_EXECUTE", "FAILED_GENERATION"), _bound(ctx, 180),
        "change set generated",
    )
    assert state == "READY_TO_EXECUTE", f"the staged policy's change set is {state!r}"
    return cn_id


def _attachments(nm, cn_id):
    pages = nm.get_paginator("list_attachments").paginate(CoreNetworkId=cn_id)
    return [a["AttachmentId"] for page in pages for a in page["Attachments"]]


def _routing_associations(nm, cn_id, **filters):
    found, token = [], None
    while True:
        kwargs = dict(filters, CoreNetworkId=cn_id)
        if token:
            kwargs["NextToken"] = token
        page = nm.list_attachment_routing_policy_associations(**kwargs)
        found.extend(page["AttachmentRoutingPolicyAssociations"])
        token = page.get("NextToken")
        if not token:
            return found


def _assert_edgeless(nm, cn_id):
    core = nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]
    assert core["State"] == "AVAILABLE", f"core network state {core['State']!r}"
    assert not core.get("Edges"), f"an unexecuted policy deployed edges: {core.get('Edges')!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAttachmentRoutingPolicyLabel with a legal label is not found for a well-formed attachment id
    the caller's core network does not hold, and refused as invalid for a malformed one; no
    routing policy association or attachment appears afterwards.
    """
    nm = ctx.client("networkmanager")
    cn_id = _edgeless_core_network(ctx, nm)
    control = _routing_associations(nm, cn_id)
    assert control == [], f"an edgeless core network listed associations {control!r}"

    got = _refusal(lambda: nm.put_attachment_routing_policy_label(
        CoreNetworkId=cn_id, AttachmentId=NEVER_CREATED_ATTACHMENT,
        RoutingPolicyLabel="EdgelessLabel1"))
    assert got == NOT_FOUND, f"labelling an unknown attachment answered {got!r}"
    malformed = _refusal(lambda: nm.put_attachment_routing_policy_label(
        CoreNetworkId=cn_id, AttachmentId=SHORT_ATTACHMENT, RoutingPolicyLabel="EdgelessLabel1"))
    assert malformed == MALFORMED, f"labelling a malformed attachment id answered {malformed!r}"

    after = _routing_associations(nm, cn_id)
    assert after == [], f"the refused label left associations {after!r}"
    attached = _attachments(nm, cn_id)
    assert attached == [], f"the refused label created attachments {attached!r}"
    _assert_edgeless(nm, cn_id)
    # Deleting a core network outlasts the cleanup budget, so the check waits for it here.
    _remove_core_network(ctx, nm, cn_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
