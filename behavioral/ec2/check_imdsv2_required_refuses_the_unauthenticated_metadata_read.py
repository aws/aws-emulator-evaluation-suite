"""imdsv2-required-refuses-the-unauthenticated-metadata-read."""
from __future__ import annotations

import json
import socket
import sys
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imdsv2-required-refuses-the-unauthenticated-metadata-read"
GROUP = "instance-data-plane"
SERVICES = ["ec2"]

_VPC_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.1.0/24"
_AGENT_PORT = 8080
_INSTANCE_TYPE = "t3.micro"
_AL2023_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CONNECT_TIMEOUT_S = 8.0
_PROBE_TIMEOUT_S = 3.0
_TTL_MAX_WAIT_S = 30.0
_TTL_MIN_ELAPSED_S = 0.5
_HTTP_UNAUTHORIZED = 401
_HTTP_OK = 200
_GONE_CODES = (
    "InvalidVpcID.NotFound",
    "InvalidSubnetID.NotFound",
    "InvalidGroup.NotFound",
    "InvalidInstanceID.NotFound",
    "InvalidRouteTableID.NotFound",
    "InvalidInternetGatewayID.NotFound",
    "InvalidAssociationID.NotFound",
    "Gateway.NotAttached",
)
# Marks the failure of a leg that asserts an exchange MUST complete, so a target with no data
# plane at all reads as a failure rather than a connection error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"
#: The sibling sentinel for a control-plane state machine the target accepted and never converged.
STATE_MARKER = "TARGET_STATE_UNIMPLEMENTED"


# timing:real-time — ttl: 1 s https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """With HttpTokens=required an unauthenticated IMDS GET answers 401 and no identity while a
    PUT-minted token answers 200 with the instance id; relaxing to optional makes the same GET answer
    200, and a 1-second-TTL token stops being honoured: the guest's own view of IMDSv2 enforcement."""
    ec2 = ctx.client("ec2")
    st: dict = {"instances": [], "sgs": [], "subnets": [], "rtbs": [], "assocs": [], "igws": []}
    try:
        _build(ctx, ec2, st)
        _legs(ctx, ec2, st)
    finally:
        _teardown(ec2, st)


# ===== the legs ==============================================================


def _legs(ctx, ec2, st) -> None:
    instance_id = st["instance"]
    ip = st["public_ip"]
    addr = ctx.endpoint_host(ip, _AGENT_PORT)

    # --- the barrier: the guest's own agent is up and is THIS run's agent ---
    hello = _poll(
        lambda: _agent(addr, "/hello"),
        lambda r: r.get("nonce") == st["nonce"],
        timeout_s=900.0,
        interval_s=10.0,
        what=(f"{DATAPLANE_MARKER}: the guest agent on {ip}:{_AGENT_PORT} answering /hello with "
              f"the nonce {st['nonce']!r} (without it a 401 below is indistinguishable from a "
              f"half-booted guest)"),
    )
    assert hello["nonce"] == st["nonce"], (
        f"{DATAPLANE_MARKER}: expected the agent to report nonce {st['nonce']!r}, got {hello!r}"
    )

    # --- L1: HttpTokens=required. The positive control and the refusal, in one probe. ---
    applied = _set_tokens(ctx, ec2, instance_id, "required")
    assert applied["HttpTokens"] == "required", (
        f"expected the applied MetadataOptions to report HttpTokens='required', got {applied!r}"
    )
    required_probe = _poll(
        lambda: _agent(addr, "/imds"),
        lambda r: r.get("unauth_status") == _HTTP_UNAUTHORIZED,
        timeout_s=180.0,
        interval_s=5.0,
        what=(f"the unauthenticated IMDS GET on {instance_id} being refused with "
              f"{_HTTP_UNAUTHORIZED} after HttpTokens was applied as 'required'"),
    )

    # positive control FIRST: the tokened path works, so the 401 is about the missing token
    assert required_probe["token_put_status"] == _HTTP_OK, (
        f"{DATAPLANE_MARKER}: the IMDSv2 session PUT to /latest/api/token must answer "
        f"{_HTTP_OK}, got {required_probe['token_put_status']!r} — with no working token path the "
        f"401 below proves only that IMDS is broken. Probe: {required_probe!r}"
    )
    assert required_probe["auth_status"] == _HTTP_OK, (
        f"{DATAPLANE_MARKER}: a GET carrying the freshly minted session token must answer "
        f"{_HTTP_OK}, got {required_probe['auth_status']!r}. Probe: {required_probe!r}"
    )
    assert required_probe["auth_body"] == instance_id, (
        f"{DATAPLANE_MARKER}: the tokened IMDS read must return the instance's own id "
        f"{instance_id!r} (the value DescribeInstances reports), got "
        f"{required_probe['auth_body']!r}"
    )
    # the refusal, and its effect-absent: no identity leaked on the unauthenticated path
    assert required_probe["unauth_status"] == _HTTP_UNAUTHORIZED, (
        f"with HttpTokens=required an IMDS GET carrying no session token must answer "
        f"{_HTTP_UNAUTHORIZED}, got {required_probe['unauth_status']!r}. Probe: {required_probe!r}"
    )
    assert instance_id not in required_probe["unauth_body"], (
        f"the refused unauthenticated read must carry no instance identity, but its body contained "
        f"{instance_id!r}: {required_probe['unauth_body']!r}"
    )
    assert required_probe["bogus_status"] == _HTTP_UNAUTHORIZED, (
        f"with HttpTokens=required a GET carrying an unknown token must answer "
        f"{_HTTP_UNAUTHORIZED} exactly as one carrying none, got "
        f"{required_probe['bogus_status']!r}. Probe: {required_probe!r}"
    )

    # --- L2: the session token is bounded by the target's own clock, not by the recording ---
    # The predicate demands this run's nonce as well as a completed lifecycle: without it an
    # unreachable agent's empty answer would satisfy the "first_status != 200" arm and the poll
    # would RETURN instead of raising.
    ttl = _poll(
        lambda: _agent(addr, "/ttl"),
        lambda r: r.get("nonce") == st["nonce"] and (
            r.get("expired_after_s") is not None or r.get("first_status") != _HTTP_OK),
        timeout_s=180.0,
        interval_s=5.0,
        what=f"the guest on {instance_id} completing a 1-second-TTL token lifecycle",
    )
    assert ttl["ttl_put_status"] == _HTTP_OK, (
        f"a PUT asking for a 1-second TTL must be accepted with {_HTTP_OK}, got "
        f"{ttl['ttl_put_status']!r}: {ttl!r}"
    )
    assert ttl["first_status"] == _HTTP_OK, (
        f"a 1-second-TTL token must be honoured at least once immediately after minting; the first "
        f"GET answered {ttl['first_status']!r}: {ttl!r}"
    )
    assert ttl["expired_after_s"] is not None, (
        f"a 1-second-TTL token must stop being honoured: {_TTL_MAX_WAIT_S}s of polling never saw "
        f"{_HTTP_UNAUTHORIZED} (last status {ttl['last_status']!r}). A target that never expires a "
        f"session token has no clock behind IMDSv2: {ttl!r}"
    )
    assert _TTL_MIN_ELAPSED_S <= ttl["expired_after_s"] < _TTL_MAX_WAIT_S, (
        f"the 1-second token must expire strictly after it was minted and well inside "
        f"{_TTL_MAX_WAIT_S}s; it was refused {ttl['expired_after_s']}s after minting, which is "
        f"outside [{_TTL_MIN_ELAPSED_S}, {_TTL_MAX_WAIT_S}): {ttl!r}"
    )

    # --- L3: restore. Relax the SAME instance and the IDENTICAL unauthenticated GET succeeds. ---
    relaxed = _set_tokens(ctx, ec2, instance_id, "optional")
    assert relaxed["HttpTokens"] == "optional", (
        f"expected the applied MetadataOptions to report HttpTokens='optional' after the "
        f"relaxation, got {relaxed!r}"
    )
    optional_probe = _poll(
        lambda: _agent(addr, "/imds"),
        lambda r: r.get("unauth_status") == _HTTP_OK,
        timeout_s=180.0,
        interval_s=5.0,
        what=(f"{DATAPLANE_MARKER}: the identical unauthenticated IMDS GET on {instance_id} "
              f"succeeding once HttpTokens is 'optional' (it was "
              f"{required_probe['unauth_status']!r} before)"),
    )
    assert optional_probe["unauth_status"] == _HTTP_OK, (
        f"{DATAPLANE_MARKER}: with HttpTokens=optional the unauthenticated IMDS GET must answer "
        f"{_HTTP_OK}, got {optional_probe['unauth_status']!r}: {optional_probe!r}"
    )
    assert optional_probe["unauth_body"] == instance_id, (
        f"{DATAPLANE_MARKER}: the permitted unauthenticated read must return this instance's own "
        f"id {instance_id!r}, got {optional_probe['unauth_body']!r} — a target answering some "
        f"other instance's identity is worse than one refusing"
    )
    assert optional_probe["auth_status"] == _HTTP_OK, (
        f"HttpTokens=optional must keep the TOKENED path working too, got "
        f"{optional_probe['auth_status']!r}: {optional_probe!r}"
    )

    # --- L4: re-break, so the bracket closes and L3 cannot be "IMDS stopped filtering ever" ---
    reapplied = _set_tokens(ctx, ec2, instance_id, "required")
    assert reapplied["HttpTokens"] == "required", (
        f"expected HttpTokens='required' after the re-tighten, got {reapplied!r}"
    )
    final_probe = _poll(
        lambda: _agent(addr, "/imds"),
        lambda r: r.get("unauth_status") == _HTTP_UNAUTHORIZED,
        timeout_s=180.0,
        interval_s=5.0,
        what=(f"the unauthenticated IMDS GET on {instance_id} being refused again after "
              f"HttpTokens was re-applied as 'required' (it answered "
              f"{optional_probe['unauth_status']!r} while optional)"),
    )
    assert final_probe["unauth_status"] == _HTTP_UNAUTHORIZED, (
        f"re-tightening to HttpTokens=required must refuse the unauthenticated GET with "
        f"{_HTTP_UNAUTHORIZED} again, got {final_probe['unauth_status']!r}: {final_probe!r}"
    )
    assert final_probe["auth_status"] == _HTTP_OK, (
        f"the tokened path must still answer {_HTTP_OK} after the re-tighten, got "
        f"{final_probe['auth_status']!r}: {final_probe!r}"
    )

    # --- the control plane agrees with the data plane, read through a different operation ---
    described = _instance(ec2, instance_id)["MetadataOptions"]
    assert described["HttpTokens"] == "required", (
        f"DescribeInstances must agree with the enforcement the data plane just demonstrated: "
        f"expected HttpTokens='required', got {described!r}"
    )


# ===== the fixture ===========================================================


def _build(ctx, ec2, st) -> None:
    """A public subnet of this check's own making, so nothing depends on an ambient default VPC."""
    name = ctx.unique_name("sim2real-b1imds2-")
    st["name"] = name
    st["nonce"] = "sim2real-nonce-" + uuid.uuid4().hex

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags_for(name)}],
    )["Vpc"]["VpcId"]
    st["vpc"] = vpc_id
    ctx.on_cleanup(lambda: _unless_gone(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    az = _usable_zones(ec2, want=1)[0]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags_for(name)}],
    )["Subnet"]["SubnetId"]
    st["subnets"].append(subnet_id)
    st["subnet"] = subnet_id
    ctx.on_cleanup(lambda: _unless_gone(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                        "InvalidSubnetID.NotFound"))
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _tags_for(name)}],
    )["InternetGateway"]["InternetGatewayId"]
    st["igws"].append(igw_id)
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)

    rtb_id = ec2.create_route_table(
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "route-table", "Tags": _tags_for(name)}],
    )["RouteTable"]["RouteTableId"]
    st["rtbs"].append(rtb_id)
    ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    st["assocs"].append(
        ec2.associate_route_table(RouteTableId=rtb_id, SubnetId=subnet_id)["AssociationId"]
    )

    sg_id = ec2.create_security_group(
        GroupName=name + "-agent", VpcId=vpc_id,
        Description="sim2real IMDSv2 enforcement check: reaches the guest probe agent",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags_for(name)}],
    )["GroupId"]
    st["sgs"].append(sg_id)
    # Only the runner's ingress ranges are admitted, and the agent is deliberately incapable of
    # returning a token or any credential material: it answers HTTP STATUS CODES plus this
    # instance's own (non-secret) instance id.
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _AGENT_PORT, "ToPort": _AGENT_PORT,
                        "IpRanges": [{"CidrIp": c, "Description": "sim2real imdsv2 probe agent"}
                                      for c in ctx.ingress_cidrs()]}],
    )

    ami = ctx.client("ssm").get_parameter(Name=_AL2023_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), (
        f"{_AL2023_AMI_PARAM} must resolve to an AMI id, got {ami!r}"
    )
    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, SecurityGroupIds=[sg_id],
        UserData=_user_data(st["nonce"]),
        # Launch already carrying the value L1 asserts, so the FIRST measurement is of a launch-time
        # setting and not only of a later modify.
        MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled",
                         "HttpPutResponseHopLimit": 2},
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": _tags_for(name)},
            {"ResourceType": "volume", "Tags": _tags_for(name)},
        ],
    )["Instances"][0]["InstanceId"]
    st["instances"].append(instance_id)
    st["instance"] = instance_id
    ctx.on_cleanup(lambda: ec2.terminate_instances(InstanceIds=[instance_id]))

    _poll(lambda: _state(ec2, instance_id), lambda s: s == "running",
          timeout_s=600.0, interval_s=5.0,
          what=f"{STATE_MARKER}: instance {instance_id} reaching 'running'")
    st["public_ip"] = _poll(
        lambda: _instance(ec2, instance_id).get("PublicIpAddress"),
        bool, timeout_s=300.0, interval_s=5.0,
        what=f"instance {instance_id} being given an auto-assigned public IPv4 address",
    )
    launched = _instance(ec2, instance_id).get("MetadataOptions")
    assert launched and launched.get("HttpTokens") == "required", (
        f"the launch-time MetadataOptions must report HttpTokens='required', got {launched!r}"
    )


def _user_data(nonce: str) -> str:
    """A stdlib HTTP agent that probes IMDS ON DEMAND and reports status codes.

    It never returns the session token, and it touches IMDS only when asked, so the agent itself
    keeps working while draft-2's HttpEndpoint=disabled leg makes IMDS unreachable.
    """
    agent = _AGENT_SOURCE.replace("__NONCE__", nonce)
    return (
        "#!/bin/bash\n"
        "set -x\n"
        "mkdir -p /opt/sim2real\n"
        "cat > /opt/sim2real/agent.py <<'SIM2REAL_AGENT_EOF'\n"
        f"{agent}"
        "SIM2REAL_AGENT_EOF\n"
        "nohup python3 /opt/sim2real/agent.py > /var/log/sim2real-agent.log 2>&1 &\n"
    )


_AGENT_SOURCE = f'''\
import json
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

NONCE = "__NONCE__"
IMDS = "http://169.254.169.254"
ID_PATH = "/latest/meta-data/instance-id"
TOKEN_PATH = "/latest/api/token"
TIMEOUT = {_PROBE_TIMEOUT_S}
TTL_MAX_WAIT = {_TTL_MAX_WAIT_S}


def imds(path, method="GET", headers=None):
    """(status, body). A transport failure is an OBSERVATION (-1), not an exception: which of a
    401 and a dropped packet happens is the whole subject."""
    req = urllib.request.Request(IMDS + path, method=method, headers=headers or {{}})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return -1, type(exc).__name__


def mint(ttl):
    return imds(TOKEN_PATH, "PUT", {{"X-aws-ec2-metadata-token-ttl-seconds": str(ttl)}})


def probe():
    put_status, token = mint(21600)
    unauth_status, unauth_body = imds(ID_PATH)
    bogus_status, _ = imds(ID_PATH, headers={{"X-aws-ec2-metadata-token": "sim2real-not-a-token"}})
    if put_status == 200 and token:
        auth_status, auth_body = imds(ID_PATH, headers={{"X-aws-ec2-metadata-token": token}})
    else:
        auth_status, auth_body = -1, ""
    return {{
        "nonce": NONCE,
        "token_put_status": put_status,
        "unauth_status": unauth_status,
        "unauth_body": unauth_body.strip(),
        "auth_status": auth_status,
        "auth_body": auth_body.strip(),
        "bogus_status": bogus_status,
    }}


def ttl_probe():
    put_status, token = mint(1)
    out = {{"nonce": NONCE, "ttl_put_status": put_status, "first_status": -1,
           "last_status": -1, "expired_after_s": None}}
    if put_status != 200 or not token:
        return out
    started = time.monotonic()
    first, _ = imds(ID_PATH, headers={{"X-aws-ec2-metadata-token": token}})
    out["first_status"] = first
    out["last_status"] = first
    while time.monotonic() - started < TTL_MAX_WAIT:
        status, _ = imds(ID_PATH, headers={{"X-aws-ec2-metadata-token": token}})
        out["last_status"] = status
        if status == 401:
            out["expired_after_s"] = round(time.monotonic() - started, 3)
            return out
        time.sleep(0.5)
    return out


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/hello"):
            body = {{"nonce": NONCE}}
        elif self.path.startswith("/imds"):
            body = probe()
        elif self.path.startswith("/ttl"):
            body = ttl_probe()
        else:
            body = {{"nonce": NONCE, "error": "unknown path " + self.path}}
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", {_AGENT_PORT}), Handler).serve_forever()
'''


# ===== in-band teardown ======================================================


def _teardown(ec2, st) -> None:
    """Ordered teardown with waits `ctx.on_cleanup`'s 60 s budget cannot afford. Runs every step,
    then raises naming each one that failed on anything but an already-gone code."""
    steps: list = []

    def _step(label, fn):
        steps.append((label, fn))

    def _vpc_gone():
        still = ec2.describe_vpcs(VpcIds=[st["vpc"]])["Vpcs"]
        raise AssertionError(f"vpc {st['vpc']} is still describable: {still!r}")

    for iid in st.get("instances", []):
        _step(f"instance {iid}", lambda i=iid: ec2.terminate_instances(InstanceIds=[i]))
    for iid in st.get("instances", []):
        _step(f"instance-wait {iid}", lambda i=iid: _poll(
            lambda: _state(ec2, i), lambda s: s in ("terminated", "__gone__"),
            timeout_s=600.0, interval_s=2.0, what=f"instance {i} reaching 'terminated'"))
    if st.get("vpc"):
        _step("eni-drain", lambda: _poll(
            lambda: _vpc_enis(ec2, st["vpc"]), lambda enis: enis == [],
            timeout_s=420.0, interval_s=2.0, what=f"every ENI in {st['vpc']!r} draining"))
    for assoc in st.get("assocs", []):
        _step(f"rtb-assoc {assoc}",
              lambda a=assoc: ec2.disassociate_route_table(AssociationId=a))
    for rtb in st.get("rtbs", []):
        _step(f"rtb {rtb}", lambda r=rtb: _retry_dependency(
            lambda: ec2.delete_route_table(RouteTableId=r)))
    for igw in st.get("igws", []):
        _step(f"igw-detach {igw}", lambda g=igw: _retry_dependency(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=g, VpcId=st["vpc"])))
        _step(f"igw {igw}", lambda g=igw: _retry_dependency(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=g)))
    for sg in st.get("sgs", []):
        _step(f"sg {sg}", lambda s=sg: _retry_dependency(
            lambda: ec2.delete_security_group(GroupId=s)))
    for subnet in st.get("subnets", []):
        _step(f"subnet {subnet}", lambda s=subnet: _retry_dependency(
            lambda: ec2.delete_subnet(SubnetId=s)))
    if st.get("vpc"):
        _step("vpc", lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=st["vpc"])))
        _step("vpc-gone", _vpc_gone)
    left: list = []
    for label, fn in steps:
        try:
            fn()
        except ClientError as exc:
            if _code(exc) not in _GONE_CODES:
                left.append(f"{label}: {_code(exc)}")
        except Exception as exc:  # noqa: BLE001 - collected, then raised below
            left.append(f"{label}: {exc!r}")
    if left:
        found = sys.exc_info()[1]
        raise AssertionError(
            (f"{found!r}; " if found else "")
            + f"teardown could not remove everything the check created: {left!r}"
        )


# ===== helpers (self-contained) =====================================


def _tags_for(name):
    return [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]


def _unless_gone(fn, code):
    """Run a backup cleanup that the ordered teardown may already have done: only *code* (the
    resource's own NotFound) counts as done; any other error still raises."""
    try:
        fn()
    except ClientError as exc:
        if _code(exc) != code:
            raise


def _code(exc):
    return exc.response.get("Error", {}).get("Code")


def _poll(probe, predicate, *, timeout_s, interval_s, what):
    """Bounded retry that RAISES on timeout — never returns its last observation."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{what} was not observed within {timeout_s}s; last saw {last!r}")


def _retry_dependency(fn, timeout_s=240.0, interval_s=2.0):
    """Retry a delete that a still-draining dependency refuses. Raises the last error."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            if _code(exc) in _GONE_CODES:
                return
            if _code(exc) not in ("DependencyViolation", "InvalidParameterDependency",
                                  "RequestLimitExceeded") or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _instance(ec2, instance_id):
    resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    assert resv and resv[0].get("Instances"), (
        f"DescribeInstances returned no instance for {instance_id!r}: {resv!r}"
    )
    return resv[0]["Instances"][0]


def _state(ec2, instance_id):
    try:
        resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        # RunInstances is eventually consistent: the id it minted can 404 for a few seconds.
        if _code(exc) == "InvalidInstanceID.NotFound":
            return "__gone__"
        raise
    if not resv or not resv[0].get("Instances"):
        return "__gone__"
    return resv[0]["Instances"][0]["State"]["Name"]


def _vpc_enis(ec2, vpc_id):
    return [
        eni["NetworkInterfaceId"]
        for page in ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
        for eni in page["NetworkInterfaces"]
    ]


def _set_tokens(ctx, ec2, instance_id, value):
    """Write HttpTokens and wait for the instance's own options block to report it APPLIED.

    ModifyInstanceMetadataOptions is asynchronous: the block reports State 'pending' until the
    instance picks the change up. The wait demands the specific value as well as 'applied', so a
    stale 'applied' block carrying the PREVIOUS value cannot satisfy it.
    """
    written = ec2.modify_instance_metadata_options(
        InstanceId=instance_id, HttpTokens=value, HttpEndpoint="enabled",
    )["InstanceMetadataOptions"]
    assert written["HttpTokens"] == value, (
        f"ModifyInstanceMetadataOptions must echo HttpTokens={value!r}, got {written!r}"
    )
    assert written["State"] in ("pending", "applied"), (
        f"expected the options State to be 'pending' or 'applied' right after the write, got "
        f"{written['State']!r}"
    )
    return _poll(
        lambda: _instance(ec2, instance_id).get("MetadataOptions", {}),
        lambda o: o.get("State") == "applied" and o.get("HttpTokens") == value,
        timeout_s=300.0, interval_s=5.0,
        what=(f"{STATE_MARKER}: instance {instance_id} reporting MetadataOptions "
              f"State='applied' with HttpTokens={value!r}"),
    )


def _agent(addr, path):
    """The guest agent's JSON answer, or {} on any transport failure.

    A failure is an OBSERVATION so the enclosing bounded poll decides, and the poll raises with a
    message rather than this returning a value that could be mistaken for a verdict.
    """
    try:
        sock = socket.create_connection(addr, timeout=_CONNECT_TIMEOUT_S)
    except OSError:
        return {}
    try:
        sock.settimeout(_CONNECT_TIMEOUT_S + _TTL_MAX_WAIT_S)
        sock.sendall(
            f"GET {path} HTTP/1.0\r\nHost: sim2real\r\nConnection: close\r\n\r\n".encode()
        )
        chunks = []
        while True:
            block = sock.recv(65536)
            if not block:
                break
            chunks.append(block)
    except OSError:
        return {}
    finally:
        sock.close()
    raw = b"".join(chunks).decode("utf-8", "replace")
    head, _, body = raw.partition("\r\n\r\n")
    if "200" not in head.split("\r\n")[0]:
        return {}
    try:
        parsed = json.loads(body)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _usable_zones(ec2, *, want):
    offered = {
        o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(usable) >= want, (
        f"need {want} available zone(s) offering {_INSTANCE_TYPE!r}; the region reports "
        f"{usable!r} out of offerings {sorted(offered)!r}"
    )
    return usable[:want]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
