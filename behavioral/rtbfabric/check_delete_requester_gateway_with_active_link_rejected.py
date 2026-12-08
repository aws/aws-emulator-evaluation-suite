"""delete-requester-gateway-with-active-link-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "delete-requester-gateway-with-active-link-rejected"
GROUP = "overly-permissive"
SERVICES = ["rtbfabric"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteRequesterGateway is rejected while an ACTIVE link still depends on it; deleting the link first unblocks it."""
    rtb = ctx.client("rtbfabric")
    network = _create_network(ctx)
    requester_gw = _create_requester_gateway(ctx, network)
    responder_gw = _create_responder_gateway(ctx, network)
    _wait_requester_active(ctx, requester_gw)
    _wait_responder_active(ctx, responder_gw)
    link_id = _create_active_link(ctx, requester_gw, responder_gw)

    # Break exactly one thing: try to delete the requester gateway while its link is still ACTIVE.
    # A gateway refuses calls as busy for a while after a link change; once that clears, the delete
    # is refused because the gateway still has a link.
    code = _error_code(lambda: _while_busy(lambda: rtb.delete_requester_gateway(gatewayId=requester_gw)))
    assert code == "ValidationException", f"expected ValidationException, got {code}"

    # Effect is absent: the gateway is still there and still ACTIVE.
    status_after = rtb.get_requester_gateway(gatewayId=requester_gw)["status"]
    assert status_after == "ACTIVE", f"expected requester gateway to remain ACTIVE after rejected delete, got {status_after}"

    # Remove the dependency, then the positive control: deletion now succeeds.
    _while_busy(lambda: rtb.delete_link(gatewayId=requester_gw, linkId=link_id))
    _poll_until(
        lambda: _requester_link_status(rtb, requester_gw, link_id),
        lambda s: s in ("DELETED", "NOT_FOUND"),
        timeout_s=300.0,
        interval_s=10.0,
    )

    # The gateway still counts the deleted link for a short while after it reads deleted.
    _while_linked(lambda: _while_busy(lambda: rtb.delete_requester_gateway(gatewayId=requester_gw)))
    final_status = _poll_until(
        lambda: _requester_gateway_status(rtb, requester_gw),
        lambda s: s in ("PENDING_DELETION", "DELETED"),
        timeout_s=300.0,
        interval_s=10.0,
    )
    assert final_status in ("PENDING_DELETION", "DELETED"), (
        f"expected requester gateway delete to succeed once its link is gone, got status {final_status}"
    )


def _create_network(ctx):
    ec2 = ctx.client("ec2")
    hold = {"gateways": set()}  # gateways placed in this network
    name = ctx.unique_name("sim2real-rtbfabric-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.99.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, hold, "delete_vpc", VpcId=vpc_id))
    _poll_until(
        lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"],
        lambda s: s == "available",
        timeout_s=60.0,
        interval_s=2.0,
    )
    az = ec2.describe_availability_zones()["AvailabilityZones"][0]["ZoneName"]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.99.1.0/24",
        AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, hold, "delete_subnet", SubnetId=subnet_id))
    sg_id = ec2.create_security_group(
        VpcId=vpc_id,
        GroupName=name,
        Description="sim2real rtbfabric behavioral test sg",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, hold, "delete_security_group", GroupId=sg_id))
    return {"vpc_id": vpc_id, "subnet_id": subnet_id, "sg_id": sg_id, "hold": hold}


def _create_requester_gateway(ctx, network):
    rtb = ctx.client("rtbfabric")
    resp = rtb.create_requester_gateway(
        vpcId=network["vpc_id"],
        subnetIds=[network["subnet_id"]],
        securityGroupIds=[network["sg_id"]],
        clientToken=ctx.unique_name("tok-"),
    )
    gateway_id = resp["gatewayId"]
    ctx.on_cleanup(_gateway_teardown(rtb, "requester", gateway_id, network["hold"]))
    return gateway_id


def _create_responder_gateway(ctx, network, port=8443, protocol="HTTPS"):
    rtb = ctx.client("rtbfabric")
    # domainName is REQUIRED by real AWS. Omitting it is rejected outright with
    # "ValidationException: Missing domain name" from CreateResponderGateway.
    resp = rtb.create_responder_gateway(
        vpcId=network["vpc_id"],
        subnetIds=[network["subnet_id"]],
        securityGroupIds=[network["sg_id"]],
        port=port,
        protocol=protocol,
        domainName=f"{ctx.unique_name('sim2real-rtb-')}.example.com",
        clientToken=ctx.unique_name("tok-"),
    )
    gateway_id = resp["gatewayId"]
    ctx.on_cleanup(_gateway_teardown(rtb, "responder", gateway_id, network["hold"]))
    return gateway_id


def _wait_requester_active(ctx, gateway_id, timeout_s=900.0):
    rtb = ctx.client("rtbfabric")
    status = _poll_until(
        lambda: rtb.get_requester_gateway(gatewayId=gateway_id)["status"],
        lambda s: s in ("ACTIVE", "ERROR"),
        timeout_s=timeout_s,
        interval_s=15.0,
    )
    assert status == "ACTIVE", f"requester gateway settled in {status}, expected ACTIVE"


def _wait_responder_active(ctx, gateway_id, timeout_s=900.0):
    rtb = ctx.client("rtbfabric")
    status = _poll_until(
        lambda: rtb.get_responder_gateway(gatewayId=gateway_id)["status"],
        lambda s: s in ("ACTIVE", "ERROR"),
        timeout_s=timeout_s,
        interval_s=15.0,
    )
    assert status == "ACTIVE", f"responder gateway settled in {status}, expected ACTIVE"


def _create_active_link(ctx, requester_gw, responder_gw, timeout_s=300.0):
    rtb = ctx.client("rtbfabric")
    created = _while_busy(
        lambda: rtb.create_link(
            gatewayId=requester_gw,
            peerGatewayId=responder_gw,
            logSettings=_log_settings(),
        )
    )
    link_id = created["linkId"]
    ctx.on_cleanup(
        _rtb_teardown(
            rtb,
            lambda: rtb.delete_link(gatewayId=requester_gw, linkId=link_id),
            lambda: rtb.get_link(gatewayId=requester_gw, linkId=link_id)["status"],
        )
    )
    _poll_until(
        lambda: rtb.get_link(gatewayId=requester_gw, linkId=link_id)["status"],
        lambda s: s == "REQUESTED",
        timeout_s=timeout_s,
        interval_s=10.0,
    )
    # The responder gateway's side of the link appears after the requester's reads REQUESTED, and
    # a gateway refuses link calls as busy for a while after it reads ACTIVE.
    _wait_responder_side(rtb, responder_gw, link_id)
    _while_busy(
        lambda: rtb.accept_link(gatewayId=responder_gw, linkId=link_id, logSettings=_log_settings())
    )
    status = _poll_until(
        lambda: rtb.get_link(gatewayId=responder_gw, linkId=link_id)["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        timeout_s=2 * timeout_s,
        interval_s=10.0,
    )
    if status != "ACTIVE":
        raise AssertionError(f"link settled in {status}, expected ACTIVE")
    return link_id


_BUSY = "The resource is currently being modified by another operation. Please try again."


def _while_busy(call, timeout_s=600.0):
    """``call()``, repeated while it is refused with the retryable ConflictException ``_BUSY``."""
    from botocore.exceptions import ClientError

    deadline, delay = time.monotonic() + timeout_s, 0.5
    while True:
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            busy = err["Code"] == "ConflictException" and err.get("Message") == _BUSY
            if not busy or time.monotonic() >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _wait_responder_side(rtb, responder_gw, link_id, timeout_s=300.0):
    """Wait until the responder gateway's side of ``link_id`` exists and reads REQUESTED."""
    from botocore.exceptions import ClientError

    def status():
        try:
            return rtb.get_link(gatewayId=responder_gw, linkId=link_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    return _poll_until(status, lambda s: s == "REQUESTED", timeout_s=timeout_s, interval_s=2.0)


def _requester_link_status(rtb, requester_gw, link_id):
    """The link's status on the requester gateway; ``"NOT_FOUND"`` once GetLink no longer finds it."""
    from botocore.exceptions import ClientError

    try:
        return rtb.get_link(gatewayId=requester_gw, linkId=link_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "NOT_FOUND"
        raise


def _while_linked(call, timeout_s=300.0):
    """``call()``, repeated while a gateway delete is refused because the gateway has a link."""
    from botocore.exceptions import ClientError

    deadline, delay = time.monotonic() + timeout_s, 0.5
    while True:
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            linked = err["Code"] == "ValidationException" and "at least one link" in err.get("Message", "")
            if not linked or time.monotonic() >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _requester_gateway_status(rtb, gateway_id):
    """The requester gateway's status; ``"DELETED"`` once GetRequesterGateway no longer finds it."""
    from botocore.exceptions import ClientError

    try:
        return rtb.get_requester_gateway(gatewayId=gateway_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "DELETED"
        raise


def _log_settings():
    return {"applicationLogs": {"sampling": {"errorLog": 0.0, "filterLog": 0.0}}}


def _poll_until(probe, predicate, timeout_s=60.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s (last={last!r})")


def _error_code(fn):
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes. A load balancer,
# directory, endpoint, cluster, function or instance in this VPC deletes ASYNCHRONOUSLY: its delete
# returns while its ENIs still sit in the subnet / security group, so an immediate DeleteSubnet /
# DeleteSecurityGroup / DeleteVpc fails with DependencyViolation -- and swallowing that leaked the
# VPC while the check PASSED. So wait (bounded) for the resource's ENIs to go, retry
# DependencyViolation inside the same window, and raise a final failure naming the ENIs still
# attached. Every other error propagates. Teardown-only: nothing run() executes calls this, so it
# cannot change the verdict. The window is shared by all of one check's network deletes.
_NET_TEARDOWN_S = 630.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, hold, op, **ident):
    if hold["gateways"]:
        raise AssertionError(
            f"{op}({ident}) not run: gateway(s) {sorted(hold['gateways'])} in this network "
            "are not deleted"
        )
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(10)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(10)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


# A gateway in the check's network holds that network: deleting its VPC, subnet or security group
# while the gateway is still creating breaks the gateway's provisioning. Its teardown waits for the
# gateway to leave every PENDING_* state, deletes it and waits until it reads DELETED or not found;
# only then does it release the network. A teardown that cannot get there raises, and every
# network delete of the check then refuses, so the network stays in place. Teardown-only. The
# window is shared by all of one check's link, routing-rule and gateway teardowns (a link or rule
# delete is retried while it is refused as still settling) and, with the network window, fits the
# suite's cleanup budget.
_GATEWAY_TEARDOWN_S = 2880.0  # a responder keeps a deleted link for minutes, then deletes slowly
_RTB_DEADLINES: dict = {}


def _rtb_deadline(rtb):
    """The end of the window this check's link, rule and gateway teardowns share."""
    import time as _time

    held = _RTB_DEADLINES.get(id(rtb))
    if held is None or held[0] is not rtb:
        held = _RTB_DEADLINES[id(rtb)] = (rtb, _time.monotonic() + _GATEWAY_TEARDOWN_S)
    return held[1]


def _rtb_settling(err):
    """A refused delete that clears once the resource, or what still depends on it, settles."""
    message = err.get("Message", "")
    return err["Code"] == "ConflictException" or (
        err["Code"] == "ValidationException"
        and ("current state" in message or "at least one link" in message)
    )


def _rtb_teardown(rtb, delete, read):
    """A link or routing-rule delete, retried while it is refused as still settling; ``read``
    returns its status, and one that reads DELETED or not found is done."""
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    def undo():
        deadline, delay = _rtb_deadline(rtb), 2.0
        while True:
            try:
                if read() == "DELETED":
                    return
                delete()
                return
            except _ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] == "ResourceNotFoundException":
                    return
                if not _rtb_settling(err) or _time.monotonic() >= deadline:
                    raise
            _time.sleep(delay)
            delay = min(delay * 2, 15.0)

    return undo


def _gateway_teardown(rtb, side, gateway_id, hold):
    """The teardown of one ``side`` ("requester" or "responder") gateway, holding ``hold``. Each
    pass also starts the delete of every other gateway still held, so the gateways of one check
    delete side by side rather than one after another."""
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    read = getattr(rtb, f"get_{side}_gateway")
    delete = getattr(rtb, f"delete_{side}_gateway")
    hold["gateways"].add(gateway_id)

    def status():
        try:
            return read(gatewayId=gateway_id)["status"]
        except _ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "DELETED"
            raise

    def start():
        """Request the delete unless the gateway is gone or still in a PENDING_* state."""
        state = status()
        if state != "DELETED" and not state.startswith("PENDING_"):
            try:
                delete(gatewayId=gateway_id)
            except _ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] != "ResourceNotFoundException" and not _rtb_settling(err):
                    raise
        return state

    hold.setdefault("starts", {})[gateway_id] = start

    def undo():
        deadline = _rtb_deadline(rtb)
        delay = 2.0
        while True:
            for other, begin in list(hold["starts"].items()):
                if other != gateway_id and other in hold["gateways"]:
                    begin()
            state = start()
            if state == "DELETED":
                break
            if _time.monotonic() >= deadline:
                raise AssertionError(
                    f"{side} gateway {gateway_id} still {state} after {_GATEWAY_TEARDOWN_S:.0f}s; "
                    "its VPC, subnet and security group are kept"
                )
            _time.sleep(delay)
            delay = min(delay * 2, 15.0)
        hold["gateways"].discard(gateway_id)

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
