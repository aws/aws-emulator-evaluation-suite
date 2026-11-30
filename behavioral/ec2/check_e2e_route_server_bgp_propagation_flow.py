"""e2e-route-server-bgp-propagation-flow."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "e2e-route-server-bgp-propagation-flow"
GROUP = "e2e"
SERVICES = ["ec2"]

VPC_CIDR = "10.241.0.0/16"
SUBNET_CIDR = "10.241.1.0/24"
CLIENT_SUBNET_CIDR = "10.241.2.0/24"
PEER_IP = "10.241.1.50"
AMAZON_SIDE_ASN = 64512
PEER_ASN = 65001
TEST_PREFIX = "192.0.2.0"
TEST_PREFIX_LEN = 24
TEST_PREFIX_CIDR = f"{TEST_PREFIX}/{TEST_PREFIX_LEN}"
BGP_PORT = 179

# A minimal eBGP speaker (RFC 4271 OPEN/KEEPALIVE/UPDATE, no auth) that an instance in the VPC
# runs to peer with the route server endpoint and announce one prefix; the customer device must
# initiate the TCP session, so it runs inside the VPC.
_AGENT_SCRIPT = r'''#!/usr/bin/env python3
import socket, struct, sys, time

TARGET_IP = "__TARGET_IP__"
TARGET_PORT = __TARGET_PORT__
MY_IP = "__PEER_IP__"
MY_ASN = __MY_ASN__
PREFIX = "__PREFIX__"
PREFIX_LEN = __PREFIX_LEN__
HOLD_TIME = 180
RUN_SECONDS = __RUN_SECONDS__


def _wrap(msg_type, body):
    return b"\xff" * 16 + struct.pack(">HB", 19 + len(body), msg_type) + body


def _cap(code, value):
    return bytes([2, 2 + len(value), code, len(value)]) + value


def build_open():
    mp = struct.pack(">HBB", 1, 0, 1)
    as4 = struct.pack(">I", MY_ASN)
    caps = _cap(1, mp) + _cap(2, b"") + _cap(65, as4)
    my_as_field = MY_ASN if MY_ASN <= 65535 else 23456
    body = (
        struct.pack(">BHH", 4, my_as_field, HOLD_TIME)
        + socket.inet_aton(MY_IP)
        + bytes([len(caps)])
        + caps
    )
    return _wrap(1, body)


def build_keepalive():
    return _wrap(4, b"")


def build_update():
    origin = bytes([0x40, 1, 1, 0])
    # The OPEN advertises the 4-octet AS capability, so AS_PATH carries 4-octet ASNs (RFC 6793).
    as_seq = bytes([2, 1]) + struct.pack(">I", MY_ASN)
    as_path = bytes([0x40, 2, len(as_seq)]) + as_seq
    next_hop = bytes([0x40, 3, 4]) + socket.inet_aton(MY_IP)
    path_attrs = origin + as_path + next_hop
    octets = (PREFIX_LEN + 7) // 8
    nlri = bytes([PREFIX_LEN]) + socket.inet_aton(PREFIX)[:octets]
    body = struct.pack(">H", 0) + struct.pack(">H", len(path_attrs)) + path_attrs + nlri
    return _wrap(2, body)


class BgpConn(object):
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _fill(self, min_bytes, timeout):
        end = time.time() + timeout
        while len(self.buf) < min_bytes:
            remaining = end - time.time()
            if remaining <= 0:
                raise socket.timeout("timed out waiting for BGP data")
            self.sock.settimeout(remaining)
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("peer closed the connection")
            self.buf += chunk

    def read_message(self, timeout=30):
        self._fill(19, timeout)
        length = struct.unpack(">H", self.buf[16:18])[0]
        self._fill(length, timeout)
        msg_type = self.buf[18]
        body = self.buf[19:length]
        self.buf = self.buf[length:]
        return msg_type, body

    def send(self, data):
        self.sock.sendall(data)


def run_session(deadline):
    sock = socket.create_connection((TARGET_IP, TARGET_PORT), timeout=15)
    conn = BgpConn(sock)
    conn.send(build_open())
    msg_type, body = conn.read_message(timeout=30)
    if msg_type != 1:
        raise ConnectionError("expected OPEN, got type %d" % msg_type)
    # The session runs on the smaller of the two OPENs' hold times (RFC 4271 4.2), so KEEPALIVEs
    # go out every third of it; a peer offering 0 disables them.
    hold = min(HOLD_TIME, struct.unpack(">H", body[3:5])[0])
    keepalive_s = hold / 3.0 if hold else None
    conn.send(build_keepalive())
    established = False
    est_deadline = time.time() + 30
    while time.time() < est_deadline and not established:
        msg_type, _ = conn.read_message(timeout=30)
        if msg_type == 4:
            established = True
        elif msg_type == 3:
            raise ConnectionError("received NOTIFICATION during session setup")
    if not established:
        raise ConnectionError("did not reach the Established state")
    conn.send(build_update())
    last_sent = time.time()
    while time.time() < deadline:
        try:
            msg_type, _ = conn.read_message(timeout=min(5, keepalive_s or 5))
            if msg_type == 3:
                raise ConnectionError("received NOTIFICATION")
        except socket.timeout:
            pass
        if keepalive_s and time.time() - last_sent >= keepalive_s:
            conn.send(build_keepalive())
            last_sent = time.time()
    sock.close()


def main():
    deadline = time.time() + RUN_SECONDS
    while time.time() < deadline:
        try:
            run_session(deadline)
        except Exception as exc:
            sys.stderr.write("bgp-agent: %s\n" % exc)
            time.sleep(10)


if __name__ == "__main__":
    main()
'''


# sweep:never — does not pass on real AWS: the session comes up but the advertised prefix never reaches GetRouteServerRoutingDatabase
@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:data-plane", "dp:native", "plane:data", "sweep:never")
def run(ctx) -> None:
    """A prefix an in-VPC eBGP speaker advertises to a route server peer appears, after
    EnableRouteServerPropagation, in GetRouteServerRoutingDatabase and the subnet route table (next
    hop the speaker's ENI); DisableRouteServerPropagation removes it.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"][0]["ZoneName"]

    vpc_id = ec2.create_vpc(CidrBlock=VPC_CIDR)["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_vpc", VpcId=vpc_id))

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=SUBNET_CIDR, AvailabilityZone=az
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_subnet", SubnetId=subnet_id))

    client_subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=CLIENT_SUBNET_CIDR, AvailabilityZone=az
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_subnet", SubnetId=client_subnet_id))

    rt_id = ec2.create_route_table(VpcId=vpc_id)["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_route_table", RouteTableId=rt_id))
    # Route server installs a route only in a table associated with a subnet of the VPC; for an
    # unassociated table it reports the route "rejected" ("Route Table is not associated to a
    # subnet in this VPC."). The client subnet's traffic to the prefix goes to the speaker.
    rt_assoc_id = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=client_subnet_id)[
        "AssociationId"
    ]
    # Disassociation answers DependencyViolation while a propagated route is still in the table.
    ctx.on_cleanup(
        lambda: _delete_net(ec2, "disassociate_route_table", AssociationId=rt_assoc_id)
    )

    rs_id = ec2.create_route_server(AmazonSideAsn=AMAZON_SIDE_ASN)["RouteServer"][
        "RouteServerId"
    ]
    ctx.on_cleanup(lambda: _teardown_route_server(ec2, rs_id))
    _poll_until(
        lambda: ec2.describe_route_servers(RouteServerIds=[rs_id])["RouteServers"][0],
        lambda r: r["State"] == "available",
        timeout_s=180,
    )

    ec2.associate_route_server(RouteServerId=rs_id, VpcId=vpc_id)
    _poll_until(
        lambda: next(
            (a for a in _get_associations_safe(ec2, rs_id) if a["VpcId"] == vpc_id), None
        ),
        lambda a: a is not None and a["State"] == "associated",
        timeout_s=180,
    )

    ep = ec2.create_route_server_endpoint(RouteServerId=rs_id, SubnetId=subnet_id)[
        "RouteServerEndpoint"
    ]
    ep_id = ep["RouteServerEndpointId"]
    ep = _poll_until(
        lambda: ec2.describe_route_server_endpoints(RouteServerEndpointIds=[ep_id])[
            "RouteServerEndpoints"
        ][0],
        lambda e: e["State"] == "available",
        timeout_s=240,
    )
    eni_address, target_port = ep["EniAddress"], BGP_PORT

    default_sg_id = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": ["default"]}]
    )["SecurityGroups"][0]["GroupId"]

    ami_id = ssm.get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]

    agent_script = (
        _AGENT_SCRIPT.replace("__TARGET_IP__", eni_address)
        .replace("__TARGET_PORT__", str(target_port))
        .replace("__PEER_IP__", PEER_IP)
        .replace("__MY_ASN__", str(PEER_ASN))
        .replace("__PREFIX__", TEST_PREFIX)
        .replace("__PREFIX_LEN__", str(TEST_PREFIX_LEN))
        .replace("__RUN_SECONDS__", "1500")
    )
    user_data = (
        "#!/bin/bash\ncat > /tmp/bgp_agent.py << 'PYEOF'\n"
        + agent_script
        + "\nPYEOF\nnohup python3 /tmp/bgp_agent.py > /var/log/bgp-agent.log 2>&1 &\n"
    )

    name = ctx.unique_name("sim2real-rsbgp-")
    resv = ec2.run_instances(
        ImageId=ami_id,
        InstanceType="t3.micro",
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet_id,
        PrivateIpAddress=PEER_IP,
        SecurityGroupIds=[default_sg_id],
        UserData=user_data,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}
        ],
    )
    instance_id = resv["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_instance(ec2, instance_id))
    _poll_until(
        lambda: _describe_instance_state_safe(ec2, instance_id),
        lambda state: state == "running",
        timeout_s=180,
    )
    # The speaker is the next hop for traffic addressed to the prefix, not to itself.
    speaker_eni_id = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0][
        "Instances"
    ][0]["NetworkInterfaces"][0]["NetworkInterfaceId"]
    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=speaker_eni_id, SourceDestCheck={"Value": False}
    )

    peer = ec2.create_route_server_peer(
        RouteServerEndpointId=ep_id,
        PeerAddress=PEER_IP,
        BgpOptions={"PeerAsn": PEER_ASN},
    )["RouteServerPeer"]
    peer_id = peer["RouteServerPeerId"]
    _poll_until(
        lambda: ec2.describe_route_server_peers(RouteServerPeerIds=[peer_id])[
            "RouteServerPeers"
        ][0],
        lambda p: p["State"] == "available",
        timeout_s=240,
    )

    # --- The core native-protocol signal: a real BGP session must come up. ---
    bgp_up = _poll_until(
        lambda: ec2.describe_route_server_peers(RouteServerPeerIds=[peer_id])[
            "RouteServerPeers"
        ][0].get("BgpStatus", {}).get("Status"),
        lambda status: status == "up",
        timeout_s=600,
        interval_s=10.0,
    )
    assert bgp_up == "up", f"expected BgpStatus.Status='up' after a real eBGP session, got {bgp_up!r}"

    # --- Enable propagation first: AWS lists a learned route in the routing database only
    # once the route server propagates to a route table. ---
    ec2.enable_route_server_propagation(RouteServerId=rs_id, RouteTableId=rt_id)
    _poll_until(
        lambda: next(
            (
                p
                for p in ec2.get_route_server_propagations(RouteServerId=rs_id)[
                    "RouteServerPropagations"
                ]
                if p["RouteTableId"] == rt_id
            ),
            None,
        ),
        lambda p: p is not None and p["State"] == "available",
        timeout_s=180,
    )

    # --- The advertised prefix must land in the routing database. ---
    def _find_route():
        routes = ec2.get_route_server_routing_database(RouteServerId=rs_id)["Routes"]
        return next((r for r in routes if r["Prefix"] == TEST_PREFIX_CIDR), None)

    route = _poll_until(_find_route, lambda r: r is not None, timeout_s=120)
    assert route["RouteServerPeerId"] == peer_id, (
        f"expected the learned route to be attributed to peer {peer_id!r}, "
        f"got {route['RouteServerPeerId']!r}"
    )
    assert route["NextHopIp"] == PEER_IP, (
        f"expected NextHopIp={PEER_IP!r}, got {route['NextHopIp']!r}"
    )
    # AsPaths is a list of strings in the EC2 model, each an AS path of space-separated ASNs.
    as_paths = route.get("AsPaths", [])
    assert any(str(PEER_ASN) in path.split() for path in as_paths), (
        f"expected AS {PEER_ASN} in the route's AsPaths, got {as_paths!r}"
    )

    # --- ... and be installed in the propagated route table. ---
    def _installed_route():
        routes = ec2.describe_route_tables(RouteTableIds=[rt_id])["RouteTables"][0]["Routes"]
        return next(
            (
                r
                for r in routes
                if r.get("DestinationCidrBlock") == TEST_PREFIX_CIDR
                and r.get("Origin") == "Advertisement"
            ),
            None,
        )

    installed = _poll_until(_installed_route, lambda r: r is not None, timeout_s=300, interval_s=10.0)
    assert installed["DestinationCidrBlock"] == TEST_PREFIX_CIDR, (
        f"expected the propagated route table to carry {TEST_PREFIX_CIDR!r} with "
        f"Origin=Advertisement, got {installed!r}"
    )
    assert installed.get("NetworkInterfaceId") == speaker_eni_id, (
        f"expected the installed route's next hop to be the speaker's ENI {speaker_eni_id!r}, "
        f"got {installed!r}"
    )

    def _installation():
        route = _find_route()
        details = (route or {}).get("RouteInstallationDetails", [])
        return next((d for d in details if d.get("RouteTableId") == rt_id), None)

    detail = _poll_until(_installation, lambda d: d is not None, timeout_s=120, interval_s=5.0)
    assert detail["RouteInstallationStatus"] == "installed", (
        f"expected the routing database to report the route installed in {rt_id!r}, got {detail!r}"
    )

    # --- Disable propagation: the installed route must disappear again. ---
    ec2.disable_route_server_propagation(RouteServerId=rs_id, RouteTableId=rt_id)
    _poll_until(
        lambda: next(
            (
                p
                for p in ec2.get_route_server_propagations(RouteServerId=rs_id)[
                    "RouteServerPropagations"
                ]
                if p["RouteTableId"] == rt_id
            ),
            None,
        ),
        lambda p: p is None,
        timeout_s=180,
    )
    gone = _poll_until(_installed_route, lambda r: r is None, timeout_s=180)
    assert gone is None, (
        f"expected {TEST_PREFIX_CIDR!r} to disappear from the route table after "
        f"DisableRouteServerPropagation, but it is still present: {gone!r}"
    )


_RS_TEARDOWN_S = 480.0
_INSTANCE_TEARDOWN_S = 300.0


def _teardown_route_server(ec2, rs_id) -> None:
    """Delete the route server's peers, endpoints, propagations and VPC associations, then the
    server, waiting out each stage: each delete is rejected while the stage before it drains.
    Discovery-based, so it removes whatever exists however far the check got; raises on a leak."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _RS_TEARDOWN_S

    def _call(fn, **kwargs):
        try:
            fn(**kwargs)
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code != "IncorrectState" and not code.endswith(("NotFound", "NotAssociated")):
                raise

    def _drain(what, live):
        while live() and time.monotonic() < deadline:
            time.sleep(10)
        left = live()
        if left:
            raise RuntimeError(f"route server {rs_id}: {what} still present after {_RS_TEARDOWN_S}s: {left}")

    def _peers():
        return [
            p["RouteServerPeerId"]
            for p in ec2.describe_route_server_peers()["RouteServerPeers"]
            if p.get("RouteServerId") == rs_id and p.get("State") not in ("deleted", "failed")
        ]

    def _endpoints():
        return [
            e["RouteServerEndpointId"]
            for e in ec2.describe_route_server_endpoints()["RouteServerEndpoints"]
            if e.get("RouteServerId") == rs_id
            and e.get("State") not in ("deleted", "delete-failed", "failed")
        ]

    def _propagations():
        return [
            p["RouteTableId"]
            for p in ec2.get_route_server_propagations(RouteServerId=rs_id)["RouteServerPropagations"]
        ]

    for peer_id in _peers():
        _call(ec2.delete_route_server_peer, RouteServerPeerId=peer_id)
    _drain("peers", _peers)
    for ep_id in _endpoints():
        _call(ec2.delete_route_server_endpoint, RouteServerEndpointId=ep_id)
    _drain("endpoints", _endpoints)
    for rt_id in _propagations():
        _call(ec2.disable_route_server_propagation, RouteServerId=rs_id, RouteTableId=rt_id)
    _drain("propagations", _propagations)
    for vpc_id in [a["VpcId"] for a in _get_associations_safe(ec2, rs_id)]:
        _call(ec2.disassociate_route_server, RouteServerId=rs_id, VpcId=vpc_id)
    _drain("VPC associations", lambda: [a["VpcId"] for a in _get_associations_safe(ec2, rs_id)])
    _call(ec2.delete_route_server, RouteServerId=rs_id)
    state = ec2.describe_route_servers(RouteServerIds=[rs_id])["RouteServers"][0]["State"]
    if state not in ("deleting", "deleted"):
        raise RuntimeError(f"route server {rs_id} is {state!r} after DeleteRouteServer")


def _terminate_instance(ec2, instance_id) -> None:
    """Terminate the BGP speaker and wait until it is gone, since its ENI pins the subnet."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + _INSTANCE_TEARDOWN_S
    while time.monotonic() < deadline:
        if _describe_instance_state_safe(ec2, instance_id) == "terminated":
            return
        time.sleep(10)
    raise RuntimeError(f"instance {instance_id} not terminated after {_INSTANCE_TEARDOWN_S}s")


def _describe_instance_state_safe(ec2, instance_id):
    # RunInstances is eventually consistent: DescribeInstances by the returned id can answer
    # InvalidInstanceID.NotFound for a brief window right after creation. That is not absence,
    # so the poll must treat it as "not ready yet", not as a hard failure.
    from botocore.exceptions import ClientError

    try:
        return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][
            0
        ]["State"]["Name"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "pending"
        raise


def _get_associations_safe(ec2, rs_id):
    from botocore.exceptions import ClientError

    try:
        return ec2.get_route_server_associations(RouteServerId=rs_id)[
            "RouteServerAssociations"
        ]
    except ClientError as err:
        if err.response["Error"]["Code"] == "InvalidRouteServerId.NotAssociated":
            return []
        raise


def _poll_until(probe, predicate, timeout_s=120.0, interval_s=3.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s, last={last!r}")


# AWS-managed ENIs of a resource in this VPC delete asynchronously, so DeleteSubnet /
# DeleteSecurityGroup / DeleteVpc fail DependencyViolation while they remain: retry that code
# inside one window shared by the network deletes, then raise naming the ENIs still attached.
_NET_TEARDOWN_S = 630.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
