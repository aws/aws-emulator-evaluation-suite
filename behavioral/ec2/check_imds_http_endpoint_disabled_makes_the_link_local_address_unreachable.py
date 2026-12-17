"""imds-http-endpoint-disabled-makes-the-link-local-address-unreachable."""
from __future__ import annotations

import json
import socket
import sys
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imds-http-endpoint-disabled-makes-the-link-local-address-unreachable"
GROUP = "instance-data-plane"
SERVICES = ["ec2"]

_VPC_CIDR = "10.74.0.0/16"
_SUBNET_CIDR = "10.74.1.0/24"
_AGENT_PORT = 8080
_INSTANCE_TYPE = "t3.micro"
_AL2023_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CONNECT_TIMEOUT_S = 8.0
_PROBE_TIMEOUT_S = 4.0
_EFFECT_TIMEOUT_S = 240.0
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
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"
STATE_MARKER = "TARGET_STATE_UNIMPLEMENTED"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """HttpEndpoint=disabled removes the 169.254.169.254 listener: a tokened read that just worked
    goes unanswered on two metadata paths while the guest's own listener keeps answering, and
    re-enabling restores the identical read without a reboot (the standard SSRF remediation)."""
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

    # --- the barrier: the guest's agent is up and is THIS run's agent ---
    hello = _poll(
        lambda: _agent(addr, "/hello"),
        lambda r: r.get("nonce") == st["nonce"],
        timeout_s=900.0, interval_s=10.0,
        what=(f"{DATAPLANE_MARKER}: the guest agent on {ip}:{_AGENT_PORT} answering /hello with "
              f"the nonce {st['nonce']!r}"),
    )
    assert hello["nonce"] == st["nonce"], (
        f"{DATAPLANE_MARKER}: expected nonce {st['nonce']!r} from the agent, got {hello!r}"
    )

    # --- L1: the positive control. IMDS is enabled and serves both paths. ---
    enabled = _set_endpoint(ctx, ec2, instance_id, "enabled")
    assert enabled["HttpEndpoint"] == "enabled", (
        f"expected the applied MetadataOptions to report HttpEndpoint='enabled', got {enabled!r}"
    )
    up = _poll(
        lambda: _agent(addr, "/imds"),
        lambda r: r.get("id_status") == _HTTP_OK,
        timeout_s=_EFFECT_TIMEOUT_S, interval_s=5.0,
        what=(f"{DATAPLANE_MARKER}: instance {instance_id} serving its own id on the IMDS path "
              f"while HttpEndpoint is 'enabled'"),
    )
    assert up["token_put_status"] == _HTTP_OK, (
        f"{DATAPLANE_MARKER}: the IMDSv2 session PUT must answer {_HTTP_OK} while the endpoint is "
        f"enabled, got {up['token_put_status']!r}: {up!r}"
    )
    assert up["id_body"] == instance_id, (
        f"{DATAPLANE_MARKER}: the enabled IMDS path must serve this instance's own id "
        f"{instance_id!r} (the value DescribeInstances reports), got {up['id_body']!r}"
    )
    assert up["doc_status"] == _HTTP_OK, (
        f"{DATAPLANE_MARKER}: the dynamic instance-identity document must also answer {_HTTP_OK} "
        f"while the endpoint is enabled, got {up['doc_status']!r}: {up!r}"
    )
    assert up["doc_body"].startswith("{"), (
        f"the identity document must be a JSON object, got {up['doc_body'][:200]!r}"
    )
    doc = json.loads(up["doc_body"])
    assert doc.get("instanceId") == instance_id, (
        f"the identity document must name this instance: expected instanceId {instance_id!r}, got "
        f"{doc!r}"
    )
    assert doc.get("region") == ctx.region, (
        f"the identity document must name the runner's region {ctx.region!r}, got {doc!r}"
    )

    # --- L2: break exactly one thing — turn the endpoint off ---
    off = _set_endpoint(ctx, ec2, instance_id, "disabled")
    assert off["HttpEndpoint"] == "disabled", (
        f"expected the applied MetadataOptions to report HttpEndpoint='disabled', got {off!r}"
    )
    # The predicate demands this run's nonce as well: without it an unreachable agent's empty answer
    # would satisfy the "id_status != 200" arm and the poll would RETURN a verdict about a dead host.
    down = _poll(
        lambda: _agent(addr, "/imds"),
        lambda r: r.get("nonce") == st["nonce"] and r.get("id_status") != _HTTP_OK,
        timeout_s=_EFFECT_TIMEOUT_S, interval_s=5.0,
        what=(f"instance {instance_id} stopping answering on the IMDS path after HttpEndpoint was "
              f"applied as 'disabled' (it served {up['id_body']!r} before)"),
    )
    # the twin control, in the same instant: the host and its network are demonstrably alive
    assert down["nonce"] == st["nonce"], (
        f"{DATAPLANE_MARKER}: the guest agent must still be answering while IMDS is disabled, or "
        f"the silence below is about a dead host rather than about the metadata endpoint: {down!r}"
    )
    assert down["id_status"] != _HTTP_OK, (
        f"with HttpEndpoint=disabled the instance-id metadata path must not answer {_HTTP_OK}; it "
        f"answered {down['id_status']!r} with body {down['id_body']!r}"
    )
    assert instance_id not in down["id_body"], (
        f"with HttpEndpoint=disabled no metadata may be served, but the body carried this "
        f"instance's id {instance_id!r}: {down['id_body']!r}"
    )
    # a SECOND independent observable on the same endpoint, so a target that special-cases one URL
    # cannot pass
    assert down["doc_status"] != _HTTP_OK, (
        f"with HttpEndpoint=disabled the dynamic instance-identity document must not answer "
        f"{_HTTP_OK} either; it answered {down['doc_status']!r}: {down!r}"
    )
    assert instance_id not in down["doc_body"], (
        f"the identity-document path must serve nothing while the endpoint is disabled, but its "
        f"body carried {instance_id!r}: {down['doc_body']!r}"
    )
    # and a THIRD: minting a session is the first thing every SDK does, and it must fail too
    assert down["token_put_status"] != _HTTP_OK, (
        f"with HttpEndpoint=disabled the session PUT to /latest/api/token must not answer "
        f"{_HTTP_OK}; it answered {down['token_put_status']!r}: {down!r}"
    )

    # --- L3: restore. The IDENTICAL read succeeds again on the same running instance. ---
    back = _set_endpoint(ctx, ec2, instance_id, "enabled")
    assert back["HttpEndpoint"] == "enabled", (
        f"expected HttpEndpoint='enabled' after the restore, got {back!r}"
    )
    again = _poll(
        lambda: _agent(addr, "/imds"),
        lambda r: r.get("id_status") == _HTTP_OK,
        timeout_s=_EFFECT_TIMEOUT_S, interval_s=5.0,
        what=(f"{DATAPLANE_MARKER}: instance {instance_id} serving its id on the IMDS path again "
              f"after HttpEndpoint was re-enabled (it answered {down['id_status']!r} while "
              f"disabled)"),
    )
    assert again["id_body"] == instance_id, (
        f"{DATAPLANE_MARKER}: the restored IMDS path must serve {instance_id!r} again, got "
        f"{again['id_body']!r}"
    )
    assert again["doc_status"] == _HTTP_OK, (
        f"{DATAPLANE_MARKER}: the identity document must be served again after the restore, got "
        f"{again['doc_status']!r}: {again!r}"
    )

    # --- the control plane agrees, read through a different operation than the mutation ---
    described = _instance(ec2, instance_id)["MetadataOptions"]
    assert described["HttpEndpoint"] == "enabled", (
        f"DescribeInstances must agree with the data plane it just demonstrated: expected "
        f"HttpEndpoint='enabled', got {described!r}"
    )


# ===== the fixture ===========================================================


def _build(ctx, ec2, st) -> None:
    """A public subnet of this check's own making, so nothing depends on an ambient default VPC."""
    name = ctx.unique_name("sim2real-b1imdsep-")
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
        Description="sim2real IMDS endpoint check: reaches the guest agent",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags_for(name)}],
    )["GroupId"]
    st["sgs"].append(sg_id)
    # Only the runner's ingress ranges are admitted. The agent returns HTTP status codes, this
    # instance's own id and its identity document — no
    # session token and no credential material ever crosses it.
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _AGENT_PORT, "ToPort": _AGENT_PORT,
                        "IpRanges": [{"CidrIp": c, "Description": "sim2real imds endpoint probe agent"}
                                      for c in ctx.ingress_cidrs()]}],
    )

    ami = ctx.client("ssm").get_parameter(Name=_AL2023_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_AL2023_AMI_PARAM} must resolve to an AMI id, got {ami!r}"
    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, SecurityGroupIds=[sg_id],
        UserData=_user_data(st["nonce"]),
        # HttpTokens=optional throughout, so this file's ONE variable is HttpEndpoint. The probe
        # still mints a session token and uses it, because that is what every SDK does.
        MetadataOptions={"HttpEndpoint": "enabled", "HttpTokens": "optional",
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


def _user_data(nonce: str) -> str:
    """A stdlib HTTP agent that probes IMDS ON DEMAND.

    It touches IMDS only when asked, never at startup, so it keeps serving /hello while the
    metadata endpoint is disabled — which is precisely the twin control L2 needs.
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
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

NONCE = "__NONCE__"
IMDS = "http://169.254.169.254"
ID_PATH = "/latest/meta-data/instance-id"
DOC_PATH = "/latest/dynamic/instance-identity/document"
TOKEN_PATH = "/latest/api/token"
TIMEOUT = {_PROBE_TIMEOUT_S}


def imds(path, method="GET", headers=None):
    """(status, body). A transport failure is an OBSERVATION (-1), not an exception: whether the
    request is answered at all is the whole subject."""
    req = urllib.request.Request(IMDS + path, method=method, headers=headers or {{}})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return -1, type(exc).__name__


def probe():
    put_status, token = imds(TOKEN_PATH, "PUT",
                             {{"X-aws-ec2-metadata-token-ttl-seconds": "21600"}})
    headers = {{"X-aws-ec2-metadata-token": token}} if put_status == 200 and token else {{}}
    id_status, id_body = imds(ID_PATH, headers=headers)
    doc_status, doc_body = imds(DOC_PATH, headers=headers)
    return {{
        "nonce": NONCE,
        "token_put_status": put_status,
        "id_status": id_status,
        "id_body": id_body.strip(),
        "doc_status": doc_status,
        "doc_body": doc_body.strip(),
    }}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/hello"):
            body = {{"nonce": NONCE}}
        elif self.path.startswith("/imds"):
            body = probe()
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


def _set_endpoint(ctx, ec2, instance_id, value):
    """Write HttpEndpoint and wait for the instance's own options block to report it APPLIED.

    The wait demands the specific value as well as 'applied', so a stale 'applied' block carrying
    the PREVIOUS value cannot satisfy it.
    """
    written = ec2.modify_instance_metadata_options(
        InstanceId=instance_id, HttpEndpoint=value,
    )["InstanceMetadataOptions"]
    assert written["HttpEndpoint"] == value, (
        f"ModifyInstanceMetadataOptions must echo HttpEndpoint={value!r}, got {written!r}"
    )
    assert written["State"] in ("pending", "applied"), (
        f"expected the options State to be 'pending' or 'applied' right after the write, got "
        f"{written['State']!r}"
    )
    return _poll(
        lambda: _instance(ec2, instance_id).get("MetadataOptions", {}),
        lambda o: o.get("State") == "applied" and o.get("HttpEndpoint") == value,
        timeout_s=300.0, interval_s=5.0,
        what=(f"{STATE_MARKER}: instance {instance_id} reporting MetadataOptions State='applied' "
              f"with HttpEndpoint={value!r}"),
    )


def _agent(addr, path):
    """The guest agent's JSON answer, or {} on any transport failure. A failure is an OBSERVATION
    so the enclosing bounded poll decides; the poll raises with a message."""
    try:
        sock = socket.create_connection(addr, timeout=_CONNECT_TIMEOUT_S)
    except OSError:
        return {}
    try:
        sock.settimeout(_CONNECT_TIMEOUT_S + 4 * _PROBE_TIMEOUT_S)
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
        f"need {want} available zone(s) offering {_INSTANCE_TYPE!r}; the region reports {usable!r}"
    )
    return usable[:want]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
