"""vpc-name-resolution-sts-interface-endpoint-private-dns-and-policy-deny-in-a-private-subnet."""
from __future__ import annotations

import ipaddress
import json
import re
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-name-resolution-sts-interface-endpoint-private-dns-and-policy-deny-in-a-private-subnet"
GROUP = "vpc-endpoint-dns-data-plane"
SERVICES = ["ec2"]

_VPC_CIDR = "10.91.0.0/16"
_SUBNET_CIDR = "10.91.1.0/24"
_INSTANCE_TYPE = "t3.micro"
_AL2023_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SSM_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_TERMINAL = ("Success", "Cancelled", "TimedOut", "Failed", "Cancelling")
_THROTTLE = ("Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyUpdates")
#: The control channel only. These three endpoints exist so SSM can reach a guest that has no
#: egress route at all; they are never the subject of an assertion.
_SSM_ENDPOINT_SERVICES = ("ssm", "ssmmessages", "ec2messages")
#: The one STS action the endpoint policy denies. Chosen because the instance role CAN call it
#: (an inline identity policy grants it), so a denial is attributable to the endpoint policy alone.
_DENIED_ACTION = "sts:GetAccessKeyInfo"
_SSM_ONLINE_TIMEOUT_S = 600
_PHASE_TIMEOUT_S = 240
_PROPAGATION_WINDOW_S = 300


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
    "cap:c5",
)
def run(ctx) -> None:
    """In a subnet with no internet or NAT gateway, an STS interface endpoint's private DNS name
    resolves in the guest to the endpoint ENI, STS answers through it, its endpoint policy deny is
    enforced on the data path, and PrivateDnsEnabled=False sends the name back to public addresses."""
    st: dict = {"subnets": [], "rt": [], "sgs": [], "instances": [], "endpoints": []}
    try:
        _build(ctx, st)
        _arms(ctx, st)
    finally:
        # In-band: an instance termination, four endpoint deletions and an ENI drain exceed the
        # cleanup budget.
        _teardown(ctx, st)


# ===== the fixture ==========================================================
def _build(ctx, st) -> None:
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-vpcdns-sts-")
    st["name"] = name
    st["account"] = sts.get_caller_identity()["Account"]

    zone = _usable_zones(ec2, 1)[0]

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags_for(name)}],
    )["Vpc"]["VpcId"]
    st["vpc"] = vpc_id
    _net(ctx, lambda: ec2.delete_vpc(VpcId=vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    # Private DNS on an interface endpoint requires both attributes.
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags_for(name + "-private")}],
    )["Subnet"]["SubnetId"]
    st["subnets"].append(subnet_id)
    st["subnet"] = subnet_id
    _net(ctx, lambda: ec2.delete_subnet(SubnetId=subnet_id))

    # An explicit route table holding ONLY the local route: no IGW and no NAT exist in this VPC.
    rt_id = ec2.create_route_table(
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "route-table", "Tags": _tags_for(name + "-rt")}],
    )["RouteTable"]["RouteTableId"]
    _net(ctx, lambda: ec2.delete_route_table(RouteTableId=rt_id))
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)["AssociationId"]
    st["rt"].append((rt_id, assoc))
    st["rt_id"] = rt_id
    _net(ctx, lambda: ec2.disassociate_route_table(AssociationId=assoc))

    host_sg = _create_sg(ctx, ec2, st, name + "-host", "sim2real vpcdns sts host")
    st["host_sg"] = host_sg
    endpoint_sg = _create_sg(ctx, ec2, st, name + "-endpoint", "sim2real vpcdns sts endpoints")
    ec2.authorize_security_group_ingress(
        GroupId=endpoint_sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                        "UserIdGroupPairs": [{"GroupId": host_sg}]}])

    for service in _SSM_ENDPOINT_SERVICES + ("sts",):
        endpoint_id = ec2.create_vpc_endpoint(
            VpcId=vpc_id, VpcEndpointType="Interface",
            ServiceName=f"com.amazonaws.{ctx.region}.{service}",
            SubnetIds=[subnet_id], SecurityGroupIds=[endpoint_sg], PrivateDnsEnabled=True,
            TagSpecifications=[{"ResourceType": "vpc-endpoint",
                                "Tags": _tags_for(f"{name}-{service}")}],
        )["VpcEndpoint"]["VpcEndpointId"]
        st["endpoints"].append(endpoint_id)
        _net(ctx, lambda e=endpoint_id: ec2.delete_vpc_endpoints(VpcEndpointIds=[e]))
        if service == "sts":
            st["sts_endpoint"] = endpoint_id

    role_name = name + "-role"
    st["role"] = role_name
    st["profile"] = role_name
    _create_instance_role(ctx, iam, role_name)

    ami = ssm.get_parameter(Name=_AL2023_AMI_PARAM)["Parameter"]["Value"]
    st["instance"] = _launch(ctx, ec2, st, ami, host_sg, subnet_id, name + "-host")

    for endpoint_id in st["endpoints"]:
        _poll(lambda e=endpoint_id: _endpoint(ec2, e)["State"], lambda s: s == "available",
              timeout_s=600, interval_s=10, what=f"interface endpoint {endpoint_id} available")

    sts_ep = _endpoint(ec2, st["sts_endpoint"])
    assert sts_ep["PrivateDnsEnabled"] is True, f"sts endpoint reports {sts_ep!r}"
    assert len(sts_ep["NetworkInterfaceIds"]) == 1, (
        f"one subnet was given, so the sts endpoint must own exactly one ENI: {sts_ep!r}")
    eni = ec2.describe_network_interfaces(
        NetworkInterfaceIds=sts_ep["NetworkInterfaceIds"])["NetworkInterfaces"][0]
    st["eni_ip"] = eni["PrivateIpAddress"]
    assert eni["SubnetId"] == subnet_id, f"sts endpoint ENI is in {eni['SubnetId']!r}"
    assert ipaddress.ip_address(st["eni_ip"]) in ipaddress.ip_network(_SUBNET_CIDR), (
        f"the sts endpoint ENI address {st['eni_ip']!r} is outside the subnet {_SUBNET_CIDR}")

    # No egress exists by construction; assert it from the control plane before the guest does.
    routes = ec2.describe_route_tables(RouteTableIds=[rt_id])["RouteTables"][0]["Routes"]
    assert [r.get("GatewayId") for r in routes] == ["local"], (
        f"the private subnet's route table must hold only the local route: {routes!r}")
    igws = ec2.describe_internet_gateways(
        Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}])["InternetGateways"]
    assert igws == [], f"an internet gateway is attached to the private VPC: {igws!r}"
    nats = [n for n in ec2.describe_nat_gateways(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NatGateways"]
        if n["State"] not in ("deleted", "failed")]
    assert nats == [], f"a NAT gateway exists in the private VPC: {nats!r}"

    described = _describe_instance(ec2, st["instance"])
    assert described.get("PublicIpAddress") is None, (
        f"the host must have no public address: {described.get('PublicIpAddress')!r}")
    info = _poll(lambda: _agent_view(ssm, st["instance"]),
                 lambda v: v is not None and v.get("PingStatus") == "Online",
                 timeout_s=_SSM_ONLINE_TIMEOUT_S, interval_s=10,
                 what=f"the SSM agent on {st['instance']} coming Online via interface endpoints")
    assert info["PingStatus"] == "Online", f"agent view was {info!r}"


# ===== the arms =============================================================
def _arms(ctx, st) -> None:
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    instance_id = st["instance"]
    host = f"sts.{ctx.region}.amazonaws.com"
    role_arn_fragment = f":assumed-role/{st['role']}/"

    # --- arm 1 + 2: resolution to the ENI, no egress, STS reachable ---------------------------
    # The identity policy granting the denied action is fresh; IAM exposes no propagation
    # condition, so the first use is a bounded retry on AccessDenied.
    first = _poll(lambda: _probe(ssm, instance_id, ctx.region),
                  lambda p: p["gaki"]["rc"] == 0 and p["gci"]["rc"] == 0,
                  timeout_s=180, interval_s=15,
                  what="get-access-key-info succeeding through the sts endpoint (IAM propagation)")
    assert first["iid"] == instance_id, f"guest read instance id {first['iid']!r}"
    assert first["addrs"] == [st["eni_ip"]], (
        f"in the guest {host!r} resolved to {first['addrs']!r} (err={first['resolve_err']!r}); "
        f"with private DNS enabled it must resolve to exactly the sts endpoint ENI "
        f"{st['eni_ip']!r}")
    assert ipaddress.ip_address(first["addrs"][0]) in ipaddress.ip_network(_SUBNET_CIDR), (
        f"resolved address {first['addrs'][0]!r} is outside the subnet {_SUBNET_CIDR}")
    # A refusal, not a reach: the guest must FAIL to connect to an unrelated public host.
    assert first["egress_rc"] != 0, (
        f"the guest reached a public address with no IGW/NAT in its VPC: rc="
        f"{first['egress_rc']!r} out={first['egress_out'][:200]!r}")
    gci = first["gci"]
    assert gci["rc"] == 0, f"get-caller-identity through the endpoint failed: {gci['err'][-400:]!r}"
    ident = json.loads(gci["out"])
    assert ident["Account"] == st["account"], f"get-caller-identity returned {ident!r}"
    assert role_arn_fragment in ident["Arn"], (
        f"get-caller-identity names {ident['Arn']!r}, expected the instance role {st['role']!r}")
    gaki = json.loads(first["gaki"]["out"])
    assert gaki.get("Account") == st["account"], (
        f"get-access-key-info returned {gaki!r}, expected Account {st['account']!r}")

    # --- arm 3: the endpoint policy denies exactly one action --------------------------------
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"},
        {"Effect": "Deny", "Principal": "*", "Action": _DENIED_ACTION, "Resource": "*"}]}
    ec2.modify_vpc_endpoint(VpcEndpointId=st["sts_endpoint"], PolicyDocument=json.dumps(policy))
    _net(ctx, lambda: ec2.modify_vpc_endpoint(VpcEndpointId=st["sts_endpoint"],
                                                   ResetPolicy=True))
    stored = json.loads(_endpoint(ec2, st["sts_endpoint"])["PolicyDocument"])
    assert any(s.get("Effect") == "Deny" and s.get("Action") == _DENIED_ACTION
               for s in stored["Statement"]), f"DescribeVpcEndpoints echoes policy {stored!r}"

    denied = _poll(lambda: _probe(ssm, instance_id, ctx.region),
                   lambda p: p["gaki"]["rc"] != 0,
                   timeout_s=_PROPAGATION_WINDOW_S, interval_s=15,
                   what="the endpoint policy deny taking effect on get-access-key-info")
    code, message = _cli_error(denied["gaki"]["err"])
    assert code == "AccessDenied", (
        f"the denied action failed with code {code!r}, expected exactly 'AccessDenied': "
        f"{denied['gaki']['err'][-400:]!r}")
    expected = (f"User: arn:aws:sts::{st['account']}:assumed-role/{st['role']}/{instance_id} "
                f"is not authorized to perform: {_DENIED_ACTION} with an explicit deny in a VPC "
                f"endpoint policy")
    # AWS ends the message with a pointer to the request's authorization details, which names a
    # per-request id: only its form is checked (the id twice, the same), then the sentence before it.
    message, _, pointer = message.partition(". Go to ")
    if pointer:
        auth_id = pointer.rsplit(" ", 1)[-1]
        assert auth_id.isalnum() and pointer.endswith(
            f"/authorization-details/{auth_id} for complete details, or call the "
            f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
        ), f"the denial's authorization-details pointer has an unexpected form: {pointer!r}"
    assert message == expected, (
        f"the AccessDenied must name the caller, the action and the VPC endpoint policy as the "
        f"source of the explicit deny: expected {expected!r}, message was {message!r}")
    assert denied["gaki"]["out"].strip() == "", (
        f"a denied call still printed a result: {denied['gaki']['out'][:200]!r}")
    # Positive control through the SAME endpoint, in the SAME invocation.
    assert denied["gci"]["rc"] == 0, (
        f"get-caller-identity must still pass the endpoint policy (it allows '*' minus "
        f"{_DENIED_ACTION}); it failed: {denied['gci']['err'][-400:]!r}")
    assert denied["addrs"] == [st["eni_ip"]], (
        f"the deny leg did not traverse the endpoint: resolved {denied['addrs']!r}")

    ec2.modify_vpc_endpoint(VpcEndpointId=st["sts_endpoint"], ResetPolicy=True)
    restored = _poll(lambda: _probe(ssm, instance_id, ctx.region),
                     lambda p: p["gaki"]["rc"] == 0,
                     timeout_s=_PROPAGATION_WINDOW_S, interval_s=15,
                     what="get-access-key-info succeeding again after ResetPolicy")
    assert json.loads(restored["gaki"]["out"]).get("Account") == st["account"], (
        f"after the reset get-access-key-info returned {restored['gaki']['out'][:200]!r}")

    # --- arm 4: withdraw the private DNS name ------------------------------------------------
    ec2.modify_vpc_endpoint(VpcEndpointId=st["sts_endpoint"], PrivateDnsEnabled=False)
    _poll(lambda: _endpoint(ec2, st["sts_endpoint"]),
          lambda e: e["State"] == "available" and e["PrivateDnsEnabled"] is False,
          timeout_s=600, interval_s=10, what="sts endpoint available with PrivateDnsEnabled=False")
    subnet = ipaddress.ip_network(_SUBNET_CIDR)
    public = _poll(lambda: _probe(ssm, instance_id, ctx.region),
                   lambda p: p["addrs"] and all(
                       ipaddress.ip_address(a) not in subnet for a in p["addrs"]),
                   timeout_s=_PROPAGATION_WINDOW_S, interval_s=15,
                   what=f"{host} resolving outside {_SUBNET_CIDR} after private DNS was disabled")
    assert st["eni_ip"] not in public["addrs"], (
        f"{host} still resolves to the endpoint ENI {st['eni_ip']!r}: {public['addrs']!r}")
    assert public["gci"]["rc"] != 0, (
        f"get-caller-identity succeeded with private DNS off and no egress route: "
        f"{public['gci']['out'][:300]!r}")
    assert public["gci"]["out"].strip() == "", (
        f"the failed call printed a result: {public['gci']['out'][:200]!r}")
    assert _cli_error(public["gci"]["err"])[0] is None, (
        f"the call reached STS and got a service error back, which needs a route the VPC "
        f"does not have: {public['gci']['err'][-400:]!r}")
    assert public["iid"] == instance_id, (
        f"the failing invocation did not also read the instance id ({public['iid']!r}); the "
        f"failure could be a dead host rather than a dead path")
    info = _agent_view(ssm, instance_id)
    assert info is not None and info["PingStatus"] == "Online", (
        f"the SSM control channel must be unaffected by the sts endpoint: {info!r}")


def _probe(ssm, instance_id, region) -> dict:
    inv = _run_phase(ssm, instance_id, _probe_script(region))
    assert inv["ResponseCode"] == 0, (
        f"the probe script itself failed on the guest (status={inv['Status']!r} "
        f"rc={inv['ResponseCode']!r}): stderr={inv['StandardErrorContent'][:400]!r}")
    return _payload_json(inv)


def _probe_script(region) -> str:
    """One guest reading. Always exits 0 and reports every sub-result, so the same code path
    serves every arm. `resolvectl flush-caches` drops systemd-resolved's cache so a transition is
    observed when the VPC resolver changes, not when a TTL happens to lapse."""
    return """set -uo pipefail
resolvectl flush-caches >/dev/null 2>&1 || true
python3 - <<'PYEOF'
import json, os, socket, subprocess, urllib.request
REGION = %s
HOST = "sts." + REGION + ".amazonaws.com"
def imds(path, token):
    req = urllib.request.Request("http://169.254.169.254" + path,
                                 headers={"X-aws-ec2-metadata-token": token})
    return urllib.request.urlopen(req, timeout=5).read().decode()
treq = urllib.request.Request("http://169.254.169.254/latest/api/token", method="PUT",
                              headers={"X-aws-ec2-metadata-token-ttl-seconds": "300"})
token = urllib.request.urlopen(treq, timeout=5).read().decode()
out = {"iid": imds("/latest/meta-data/instance-id", token)}
role = imds("/latest/meta-data/iam/security-credentials/", token).strip().splitlines()[0]
key_id = json.loads(imds("/latest/meta-data/iam/security-credentials/" + role, token))["AccessKeyId"]
try:
    out["addrs"] = sorted({a[4][0] for a in socket.getaddrinfo(HOST, 443, socket.AF_INET)})
    out["resolve_err"] = ""
except Exception as exc:
    out["addrs"] = []
    out["resolve_err"] = repr(exc)
env = dict(os.environ, AWS_MAX_ATTEMPTS="1", AWS_RETRY_MODE="standard", AWS_PAGER="")
def aws_once(args):
    cmd = ["aws", "sts", *args, "--region", REGION, "--endpoint-url", "https://" + HOST,
           "--output", "json", "--cli-connect-timeout", "10", "--cli-read-timeout", "10"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)
        return {"rc": r.returncode, "out": r.stdout, "err": r.stderr[-1500:]}
    except subprocess.TimeoutExpired:
        return {"rc": 124, "out": "", "err": "subprocess timeout"}
def aws(*args):
    # A connection-level failure (no service error in stderr) is retried, so a transient on a
    # freshly-available endpoint ENI cannot fail an arm; a SERVICE error is returned at once.
    for attempt in range(3):
        res = aws_once(args)
        res["attempts"] = attempt + 1
        if res["rc"] == 0 or "An error occurred (" in res["err"]:
            return res
    return res
out["gci"] = aws("get-caller-identity")
out["gaki"] = aws("get-access-key-info", "--access-key-id", key_id)
try:
    body = urllib.request.urlopen("https://checkip.amazonaws.com", timeout=8).read().decode()
    out["egress_rc"], out["egress_out"] = 0, body
except Exception as exc:
    out["egress_rc"], out["egress_out"] = 1, repr(exc)
print(json.dumps(out))
PYEOF
""" % json.dumps(region)


def _cli_error(stderr):
    """(code, message) from the AWS CLI's `An error occurred (Code) when calling ...: msg`, or
    (None, stderr) when no service error was returned at all (a connection failure)."""
    # CLI v2 may insert "(reached max retries: N)" between the operation name and the colon.
    m = re.search(r"An error occurred \(([^)]+)\) when calling the \w+ operation"
                  r"(?: \([^)]*\))?: (.*)", stderr, re.S)
    if m is None:
        return None, stderr
    return m.group(1), m.group(2).strip()


# ===== in-band teardown =====================================================
def _teardown(ctx, st) -> None:
    """Run every delete in order, collect each failure that is not a not-found, then raise them."""
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    steps: list = []
    if st.get("endpoints"):
        steps.append(("endpoints", lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=st["endpoints"])))
    if st.get("instances"):
        steps.append(("instances", lambda: _terminate_and_wait(ec2, st["instances"])))
    if st.get("profile"):
        steps.append(("instance-profile", lambda: _drop_instance_profile(iam, st["profile"], st["role"])))
    if st.get("role"):
        steps.append(("role", lambda: _drop_role(iam, st["role"])))
    if st.get("vpc"):
        steps.append(("eni-drain", lambda: _poll(
            lambda: _vpc_enis(ec2, st["vpc"]), lambda enis: enis == [],
            timeout_s=600, interval_s=2, what=f"every ENI in {st['vpc']!r} draining")))
    for sg in reversed(st.get("sgs", [])):
        steps.append((f"sg-rules {sg}", lambda s=sg: _revoke_all(ec2, s)))
    for sg in reversed(st.get("sgs", [])):
        steps.append((f"sg {sg}", lambda s=sg: _retry_dependency(
            lambda: ec2.delete_security_group(GroupId=s))))
    for rt_id, assoc in st.get("rt", []):
        steps.append((f"rt-assoc {assoc}", lambda a=assoc: ec2.disassociate_route_table(AssociationId=a)))
        steps.append((f"rt {rt_id}", lambda r=rt_id: _retry_dependency(
            lambda: ec2.delete_route_table(RouteTableId=r))))
    for subnet in st.get("subnets", []):
        steps.append((f"subnet {subnet}", lambda s=subnet: _retry_dependency(
            lambda: ec2.delete_subnet(SubnetId=s))))
    if st.get("vpc"):
        steps.append(("vpc", lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=st["vpc"]))))
        steps.append(("vpc-gone", lambda: _vpc_still_there(ec2, st["vpc"])))
    left: list = []
    for label, fn in steps:
        try:
            fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code not in _GONE_CODES:
                left.append(f"{label}: {code}")
        except Exception as exc:  # noqa: BLE001 - collected, then raised below
            left.append(f"{label}: {exc!r}")
    if left:
        found = sys.exc_info()[1]
        raise AssertionError(
            (f"{found!r}; " if found else "")
            + f"teardown could not remove everything the check created: {left!r}"
        )


def _vpc_still_there(ec2, vpc_id):
    """Raise unless DescribeVpcs reports the VPC gone (its InvalidVpcID.NotFound is a gone code)."""
    still = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    raise AssertionError(f"vpc {vpc_id} is still describable: {still!r}")


# ===== helpers ==============================================================
_GONE_CODES = ("NoSuchEntity", "InvalidVpcID.NotFound", "InvalidSubnetID.NotFound",
               "InvalidRouteTableID.NotFound", "InvalidGroup.NotFound",
               "InvalidInstanceID.NotFound", "InvalidAssociationID.NotFound",
               "InvalidVpcEndpointId.NotFound", "InvalidPermission.NotFound")


def _net(ctx, fn):
    """Register a cleanup net; the in-band teardown usually removed the resource already."""
    def _run():
        try:
            fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _GONE_CODES:
                raise
    ctx.on_cleanup(_run)


def _tags_for(name):
    return [{"Key": "Name", "Value": name},
            {"Key": "sim2real", "Value": "vpcdns-sts-interface-endpoint"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _call_with_retry(fn, codes=_THROTTLE, retries=30, delay=5.0):
    last = None
    for _ in range(retries):
        try:
            return fn()
        except ClientError as exc:
            last = exc
            if exc.response.get("Error", {}).get("Code") in codes:
                time.sleep(delay)
                continue
            raise
    raise last


def _poll(probe, predicate, timeout_s, interval_s=5.0, what=""):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s}s (last observed: {last!r})")
        time.sleep(interval_s)


def _retry_dependency(fn, timeout_s=300, interval_s=10, codes=("DependencyViolation",)):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in codes and time.monotonic() < deadline:
                time.sleep(interval_s)
                continue
            raise


def _usable_zones(ec2, want):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(usable) >= want, (
        f"need {want} available AZs offering {_INSTANCE_TYPE}; offerings {sorted(offered)!r}, "
        f"usable {usable!r}")
    return usable[:want]


def _create_sg(ctx, ec2, st, group_name, description):
    sg = ec2.create_security_group(
        GroupName=group_name, Description=description, VpcId=st["vpc"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags_for(group_name)}],
    )["GroupId"]
    st["sgs"].append(sg)
    _net(ctx, lambda: ec2.delete_security_group(GroupId=sg))
    return sg


def _revoke_all(ec2, sg):
    """Cross-group references block deletion of the referenced group, so revoke first."""
    group = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]
    if group.get("IpPermissions"):
        ec2.revoke_security_group_ingress(GroupId=sg, IpPermissions=group["IpPermissions"])


def _endpoint(ec2, endpoint_id):
    return ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]


def _vpc_enis(ec2, vpc_id):
    return [e["NetworkInterfaceId"] for e in ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]]


def _launch(ctx, ec2, st, ami, sg, subnet_id, tag_name):
    instance_id = _call_with_retry(
        lambda: ec2.run_instances(
            ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "Groups": [sg],
                                "AssociatePublicIpAddress": False}],
            IamInstanceProfile={"Name": st["profile"]},
            MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
            TagSpecifications=[{"ResourceType": rt, "Tags": _tags_for(tag_name)}
                               for rt in ("instance", "volume")],
        ),
        codes=_THROTTLE + ("InvalidParameterValue",), retries=30, delay=5.0,
    )["Instances"][0]["InstanceId"]
    st["instances"].append(instance_id)
    _net(ctx, lambda: ec2.terminate_instances(InstanceIds=[instance_id]))
    return instance_id


def _describe_instance(ec2, instance_id):
    return _call_with_retry(
        lambda: ec2.describe_instances(InstanceIds=[instance_id]),
        codes=_THROTTLE + ("InvalidInstanceID.NotFound",), retries=12, delay=5.0,
    )["Reservations"][0]["Instances"][0]


def _terminate_and_wait(ec2, instance_ids, timeout_s=600):
    ec2.terminate_instances(InstanceIds=list(instance_ids))
    _poll(lambda: [i["State"]["Name"]
                   for r in _call_with_retry(
                       lambda: ec2.describe_instances(InstanceIds=list(instance_ids)),
                       codes=_THROTTLE + ("InvalidInstanceID.NotFound",),
                       retries=12, delay=5.0)["Reservations"]
                   for i in r["Instances"]],
          lambda states: all(s == "terminated" for s in states),
          timeout_s=timeout_s, interval_s=10,
          what=f"instances {list(instance_ids)!r} reaching terminated")


def _create_instance_role(ctx, iam, role_name):
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
         "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                    Description="sim2real vpcdns sts endpoint host",
                    Tags=[{"Key": "sim2real", "Value": "vpcdns-sts-interface-endpoint"}])
    _net(ctx, lambda: iam.delete_role(RoleName=role_name))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_SSM_CORE_POLICY)
    _net(ctx, lambda: iam.detach_role_policy(RoleName=role_name,
                                                  PolicyArn=_SSM_CORE_POLICY))
    # The identity policy GRANTS the action the endpoint policy will deny, so a denial seen in
    # the guest is attributable to the endpoint policy and nothing else.
    iam.put_role_policy(RoleName=role_name, PolicyName="allow-get-access-key-info",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                            {"Effect": "Allow", "Action": _DENIED_ACTION, "Resource": "*"}]}))
    _net(ctx, lambda: iam.delete_role_policy(RoleName=role_name,
                                                  PolicyName="allow-get-access-key-info"))
    iam.create_instance_profile(
        InstanceProfileName=role_name,
        Tags=[{"Key": "sim2real", "Value": "vpcdns-sts-interface-endpoint"}])
    _net(ctx, lambda: iam.delete_instance_profile(InstanceProfileName=role_name))
    iam.add_role_to_instance_profile(InstanceProfileName=role_name, RoleName=role_name)
    _net(ctx, lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=role_name, RoleName=role_name))
    # IAM exposes no "usable" condition; RunInstances' bounded retry on InvalidParameterValue in
    # _launch is what makes this correct -- no sleep here.


def _drop_instance_profile(iam, profile_name, role_name):
    for attempt in range(10):
        try:
            iam.remove_role_from_instance_profile(
                InstanceProfileName=profile_name, RoleName=role_name)
            break
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                break
            if attempt == 9:
                raise
            time.sleep(5)
    iam.delete_instance_profile(InstanceProfileName=profile_name)


def _drop_role(iam, role_name):
    for detach in (lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_SSM_CORE_POLICY),
                   lambda: iam.delete_role_policy(RoleName=role_name,
                                                  PolicyName="allow-get-access-key-info")):
        try:
            detach()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise
    for attempt in range(10):
        try:
            iam.delete_role(RoleName=role_name)
            return
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DeleteConflict" and attempt < 9:
                time.sleep(5)
                continue
            raise


def _agent_view(ssm, instance_id):
    for page in ssm.get_paginator("describe_instance_information").paginate(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]):
        for info in page["InstanceInformationList"]:
            if info.get("InstanceId") == instance_id:
                return info
    return None


def _run_phase(ssm, instance_id, script, timeout_s=_PHASE_TIMEOUT_S):
    sent = _call_with_retry(lambda: ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
        Parameters={"commands": [script]}, TimeoutSeconds=300, Comment=CHECK[:100]))
    command_id = sent["Command"]["CommandId"]

    def _inv():
        try:
            return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvocationDoesNotExist":
                return None
            raise

    return _poll(_inv, lambda i: i is not None and i.get("Status") in _TERMINAL,
                 timeout_s=timeout_s, interval_s=5.0,
                 what=f"invocation {command_id} on {instance_id} reaching a terminal status")


def _payload_json(inv):
    lines = [ln for ln in inv["StandardOutputContent"].splitlines() if ln.strip()]
    assert lines, (
        f"the guest reported no stdout at all: {inv.get('StatusDetails')!r} "
        f"stderr={inv.get('StandardErrorContent')!r}")
    return json.loads(lines[-1])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
