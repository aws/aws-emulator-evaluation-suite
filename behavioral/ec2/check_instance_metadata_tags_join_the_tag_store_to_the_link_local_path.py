"""instance-metadata-tags-join-the-tag-store-to-the-link-local-path."""
from __future__ import annotations

import json
import socket
import sys
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-metadata-tags-join-the-tag-store-to-the-link-local-path"
GROUP = "instance-data-plane"
SERVICES = ["ec2"]

_VPC_CIDR = "10.75.0.0/16"
_SUBNET_CIDR = "10.75.1.0/24"
_AGENT_PORT = 8080
_INSTANCE_TYPE = "t3.micro"
_AL2023_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CONNECT_TIMEOUT_S = 8.0
_PROBE_TIMEOUT_S = 4.0
_EFFECT_TIMEOUT_S = 240.0
_JOIN_TIMEOUT_S = 300.0
_HTTP_OK = 200
_LIVE_KEY = "sim2real-live"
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """InstanceMetadataTags joins the tag store to the link-local metadata path: disabled, the tags
    category is not served while instance-id is; enabled, the served key set equals DescribeTags,
    and CreateTags/DeleteTags on the running instance appear and disappear there without a restart."""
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

    # --- L1: launched with the DEFAULT (disabled). Tags are not served; identity is. ---
    launched = _instance(ec2, instance_id)["MetadataOptions"]
    assert launched.get("InstanceMetadataTags") == "disabled", (
        f"this check launches with InstanceMetadataTags='disabled' so L1 measures the documented "
        f"default; DescribeInstances reports {launched!r}"
    )
    closed = _poll(
        lambda: _agent(addr, "/tags"),
        lambda r: r.get("id_status") == _HTTP_OK,
        timeout_s=_EFFECT_TIMEOUT_S, interval_s=5.0,
        what=(f"{DATAPLANE_MARKER}: instance {instance_id} serving its instance-id category, which "
              f"is the twin control that makes the tags category's silence meaningful"),
    )
    assert closed["id_body"] == instance_id, (
        f"{DATAPLANE_MARKER}: the instance-id category must serve {instance_id!r}, got "
        f"{closed['id_body']!r}"
    )
    assert closed["list_status"] != _HTTP_OK, (
        f"with InstanceMetadataTags=disabled the tags category must not answer {_HTTP_OK}; it "
        f"answered {closed['list_status']!r} with body {closed['list_body']!r}"
    )
    assert "sim2real" not in closed["list_body"], (
        f"with InstanceMetadataTags=disabled no tag key may be served, but the body carried one: "
        f"{closed['list_body']!r}"
    )

    # --- L2: enable it. The served key set must EQUAL the key set DescribeTags reports. ---
    on = _set_metadata_tags(ctx, ec2, instance_id, "enabled")
    assert on["InstanceMetadataTags"] == "enabled", (
        f"expected the applied MetadataOptions to report InstanceMetadataTags='enabled', got {on!r}"
    )
    opened = _poll(
        lambda: _agent(addr, "/tags"),
        lambda r: r.get("list_status") == _HTTP_OK,
        timeout_s=_EFFECT_TIMEOUT_S, interval_s=5.0,
        what=(f"{DATAPLANE_MARKER}: instance {instance_id} serving the tags category after "
              f"InstanceMetadataTags was applied as 'enabled' (it answered "
              f"{closed['list_status']!r} before)"),
    )
    api_keys = _api_tag_keys(ec2, instance_id)
    served_keys = set(opened["list_body"].split())
    assert served_keys == api_keys, (
        f"{DATAPLANE_MARKER}: the metadata path must serve exactly the tag keys DescribeTags "
        f"reports for {instance_id}. DescribeTags says {sorted(api_keys)!r}; 169.254.169.254 "
        f"served {sorted(served_keys)!r}"
    )
    served_name = _served_value(addr, "Name")
    assert served_name == st["name_value"], (
        f"{DATAPLANE_MARKER}: the per-key metadata path must serve the exact tag VALUE this run "
        f"wrote. Expected {st['name_value']!r} for key 'Name', got {served_name!r}"
    )

    # --- L3: the live join. CreateTags on the RUNNING instance must reach the endpoint. ---
    live_value = "sim2real-live-" + uuid.uuid4().hex
    ec2.create_tags(Resources=[instance_id], Tags=[{"Key": _LIVE_KEY, "Value": live_value}])
    ctx.on_cleanup(lambda: ec2.delete_tags(
        Resources=[instance_id], Tags=[{"Key": _LIVE_KEY, "Value": live_value}]))
    grown = _poll(
        lambda: _agent(addr, f"/tag?key={_LIVE_KEY}"),
        lambda r: r.get("value_status") == _HTTP_OK and r.get("value_body") == live_value,
        timeout_s=_JOIN_TIMEOUT_S, interval_s=5.0,
        what=(f"{DATAPLANE_MARKER}: the tag {_LIVE_KEY!r}={live_value!r} written to the RUNNING "
              f"instance {instance_id} becoming readable on 169.254.169.254 without a restart"),
    )
    assert grown["value_body"] == live_value, (
        f"{DATAPLANE_MARKER}: expected the metadata path to serve {live_value!r} for key "
        f"{_LIVE_KEY!r}, got {grown['value_body']!r}"
    )
    grown_api = _api_tag_keys(ec2, instance_id)
    assert grown_api == api_keys | {_LIVE_KEY}, (
        f"DescribeTags must report exactly one more key after the CreateTags: expected "
        f"{sorted(api_keys | {_LIVE_KEY})!r}, got {sorted(grown_api)!r}"
    )
    grown_list = _poll(
        lambda: _agent(addr, "/tags"),
        lambda r: r.get("list_status") == _HTTP_OK and _LIVE_KEY in r.get("list_body", "").split(),
        timeout_s=_JOIN_TIMEOUT_S, interval_s=5.0,
        what=(f"{DATAPLANE_MARKER}: the tags LISTING on 169.254.169.254 growing to include "
              f"{_LIVE_KEY!r}"),
    )
    assert set(grown_list["list_body"].split()) == grown_api, (
        f"{DATAPLANE_MARKER}: after the CreateTags the served key set must again equal DescribeTags' "
        f"set: DescribeTags {sorted(grown_api)!r} vs served "
        f"{sorted(set(grown_list['list_body'].split()))!r}"
    )

    # --- L3b: DeleteTags removes it again, on the same path, with no restart ---
    ec2.delete_tags(Resources=[instance_id], Tags=[{"Key": _LIVE_KEY, "Value": live_value}])
    shrunk = _poll(
        lambda: _agent(addr, f"/tag?key={_LIVE_KEY}"),
        lambda r: r.get("list_status") == _HTTP_OK and r.get("value_status") != _HTTP_OK,
        timeout_s=_JOIN_TIMEOUT_S, interval_s=5.0,
        what=(f"the per-key metadata path for {_LIVE_KEY!r} stopping answering {_HTTP_OK} after "
              f"DeleteTags, while the tags LISTING keeps answering (the twin control)"),
    )
    assert shrunk["value_status"] != _HTTP_OK, (
        f"after DeleteTags the metadata path for {_LIVE_KEY!r} must not answer {_HTTP_OK}; it "
        f"answered {shrunk['value_status']!r} with {shrunk['value_body']!r}"
    )
    assert live_value not in shrunk["value_body"], (
        f"a deleted tag's value must not still be served: the body carried {live_value!r}"
    )
    assert set(shrunk["list_body"].split()) == api_keys, (
        f"{DATAPLANE_MARKER}: after DeleteTags the served key set must be back to exactly the "
        f"pre-CreateTags set {sorted(api_keys)!r}, got "
        f"{sorted(set(shrunk['list_body'].split()))!r}"
    )

    # --- L4: re-break. Disabling again closes the category, identity still served. ---
    off = _set_metadata_tags(ctx, ec2, instance_id, "disabled")
    assert off["InstanceMetadataTags"] == "disabled", (
        f"expected InstanceMetadataTags='disabled' after the re-disable, got {off!r}"
    )
    reclosed = _poll(
        lambda: _agent(addr, "/tags"),
        lambda r: r.get("id_status") == _HTTP_OK and r.get("list_status") != _HTTP_OK,
        timeout_s=_EFFECT_TIMEOUT_S, interval_s=5.0,
        what=(f"instance {instance_id} stopping serving the tags category after "
              f"InstanceMetadataTags was re-applied as 'disabled', while still serving its "
              f"instance-id category"),
    )
    assert reclosed["list_status"] != _HTTP_OK, (
        f"re-disabling must close the tags category again; it answered "
        f"{reclosed['list_status']!r}: {reclosed!r}"
    )
    assert reclosed["id_body"] == instance_id, (
        f"{DATAPLANE_MARKER}: the instance-id category must still serve {instance_id!r} after the "
        f"tags category was closed, got {reclosed['id_body']!r}"
    )
    # the control plane agrees, read through a different operation than the mutation
    described = _instance(ec2, instance_id)["MetadataOptions"]
    assert described["InstanceMetadataTags"] == "disabled", (
        f"DescribeInstances must agree with the data plane it just demonstrated: expected "
        f"InstanceMetadataTags='disabled', got {described!r}"
    )


def _served_value(addr, key):
    """The value 169.254.169.254 serves for one tag key, or a legible sentinel string."""
    probe = _agent(addr, f"/tag?key={key}")
    if probe.get("value_status") != _HTTP_OK:
        return f"__status_{probe.get('value_status')!r}__"
    return probe.get("value_body", "")


def _api_tag_keys(ec2, instance_id):
    """The tag keys DescribeTags reports for this instance — the independent control-plane read."""
    keys = set()
    for page in ec2.get_paginator("describe_tags").paginate(
            Filters=[{"Name": "resource-id", "Values": [instance_id]}]):
        for tag in page["Tags"]:
            keys.add(tag["Key"])
    assert keys, f"DescribeTags reported no tags at all for {instance_id!r}"
    return keys


# ===== the fixture ===========================================================


def _build(ctx, ec2, st) -> None:
    """A public subnet of this check's own making, so nothing depends on an ambient default VPC."""
    name = ctx.unique_name("sim2real-b1imdstag-")
    st["name"] = name
    st["name_value"] = name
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
        Description="sim2real IMDS tags check: reaches the guest probe agent",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags_for(name)}],
    )["GroupId"]
    st["sgs"].append(sg_id)
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _AGENT_PORT, "ToPort": _AGENT_PORT,
                        "IpRanges": [{"CidrIp": c, "Description": "sim2real imds tags probe agent"}
                                      for c in ctx.ingress_cidrs()]}],
    )

    ami = ctx.client("ssm").get_parameter(Name=_AL2023_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_AL2023_AMI_PARAM} must resolve to an AMI id, got {ami!r}"
    # Instance tag keys are restricted while metadata tags are enabled (no space, no '/'), so both
    # keys here are drawn from the documented safe set: letters, digits and '+ - = . , _ : @'.
    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, SecurityGroupIds=[sg_id],
        UserData=_user_data(st["nonce"]),
        MetadataOptions={"HttpEndpoint": "enabled", "HttpTokens": "required",
                         "HttpPutResponseHopLimit": 2, "InstanceMetadataTags": "disabled"},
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
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

NONCE = "__NONCE__"
IMDS = "http://169.254.169.254"
ID_PATH = "/latest/meta-data/instance-id"
TAGS_PATH = "/latest/meta-data/tags/instance"
TOKEN_PATH = "/latest/api/token"
TIMEOUT = {_PROBE_TIMEOUT_S}


def imds(path, method="GET", headers=None):
    """(status, body). A transport failure is an OBSERVATION (-1), not an exception."""
    req = urllib.request.Request(IMDS + path, method=method, headers=headers or {{}})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return -1, type(exc).__name__


def session():
    status, token = imds(TOKEN_PATH, "PUT",
                         {{"X-aws-ec2-metadata-token-ttl-seconds": "21600"}})
    return ({{"X-aws-ec2-metadata-token": token}} if status == 200 and token else {{}}), status


def probe(key=None):
    headers, put_status = session()
    id_status, id_body = imds(ID_PATH, headers=headers)
    list_status, list_body = imds(TAGS_PATH, headers=headers)
    value_status, value_body = -1, ""
    if key:
        value_status, value_body = imds(TAGS_PATH + "/" + key, headers=headers)
    return {{
        "nonce": NONCE,
        "token_put_status": put_status,
        "id_status": id_status,
        "id_body": id_body.strip(),
        "list_status": list_status,
        "list_body": list_body.strip(),
        "value_status": value_status,
        "value_body": value_body.strip(),
    }}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/hello":
            body = {{"nonce": NONCE}}
        elif parsed.path == "/tags":
            body = probe()
        elif parsed.path == "/tag":
            key = urllib.parse.parse_qs(parsed.query).get("key", [""])[0]
            body = probe(key)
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
    """Ordered teardown with waits `ctx.on_cleanup`'s 60 s budget cannot afford; runs every step,
    then raises the ones that failed."""
    steps = [(f"instance {iid}", lambda i=iid: ec2.terminate_instances(InstanceIds=[i]))
             for iid in st.get("instances", [])]
    steps += [(f"instance-wait {iid}", lambda i=iid: _poll(
        lambda: _state(ec2, i), lambda s: s in ("terminated", "__gone__"),
        timeout_s=600.0, interval_s=2.0, what=f"instance {i} reaching 'terminated'"))
        for iid in st.get("instances", [])]
    if st.get("vpc"):
        steps.append(("eni-drain", lambda: _poll(
            lambda: _vpc_enis(ec2, st["vpc"]), lambda enis: enis == [],
            timeout_s=420.0, interval_s=2.0, what=f"every ENI in {st['vpc']!r} draining")))
    steps += [(f"rtb-assoc {assoc}", lambda a=assoc: ec2.disassociate_route_table(AssociationId=a))
              for assoc in st.get("assocs", [])]
    steps += [(f"rtb {rtb}", lambda r=rtb: _retry_dependency(
        lambda: ec2.delete_route_table(RouteTableId=r))) for rtb in st.get("rtbs", [])]
    for igw in st.get("igws", []):
        steps.append((f"igw-detach {igw}", lambda g=igw: _retry_dependency(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=g, VpcId=st["vpc"]))))
        steps.append((f"igw {igw}", lambda g=igw: _retry_dependency(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=g))))
    steps += [(f"sg {sg}", lambda s=sg: _retry_dependency(
        lambda: ec2.delete_security_group(GroupId=s))) for sg in st.get("sgs", [])]
    steps += [(f"subnet {subnet}", lambda s=subnet: _retry_dependency(
        lambda: ec2.delete_subnet(SubnetId=s))) for subnet in st.get("subnets", [])]
    if st.get("vpc"):
        steps.append(("vpc", lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=st["vpc"]))))
        steps.append(("vpc-gone", lambda: _assert_vpc_gone(ec2, st["vpc"])))
    left: list[str] = []
    for label, fn in steps:
        try:
            fn()
        except ClientError as exc:
            if _code(exc) not in _GONE_CODES:
                left.append(f"{label}: {_code(exc)}")
        except Exception as exc:  # noqa: BLE001 — collected, raised after every step ran
            left.append(f"{label}: {exc!r}")
    if left:
        found = sys.exc_info()[1]
        raise AssertionError(
            (f"{found!r}; " if found else "")
            + f"teardown could not remove everything the check created: {left!r}"
        )


def _assert_vpc_gone(ec2, vpc_id) -> None:
    still = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    raise AssertionError(f"vpc {vpc_id} is still describable: {still!r}")


# ===== helpers ===============================================================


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


def _set_metadata_tags(ctx, ec2, instance_id, value):
    """Write InstanceMetadataTags and wait for the options block to report it APPLIED with that
    exact value, so a stale 'applied' block carrying the previous value cannot satisfy the wait."""
    written = ec2.modify_instance_metadata_options(
        InstanceId=instance_id, InstanceMetadataTags=value,
    )["InstanceMetadataOptions"]
    assert written["InstanceMetadataTags"] == value, (
        f"ModifyInstanceMetadataOptions must echo InstanceMetadataTags={value!r}, got {written!r}"
    )
    assert written["State"] in ("pending", "applied"), (
        f"expected the options State to be 'pending' or 'applied' right after the write, got "
        f"{written['State']!r}"
    )
    return _poll(
        lambda: _instance(ec2, instance_id).get("MetadataOptions", {}),
        lambda o: o.get("State") == "applied" and o.get("InstanceMetadataTags") == value,
        timeout_s=300.0, interval_s=5.0,
        what=(f"{STATE_MARKER}: instance {instance_id} reporting MetadataOptions State='applied' "
              f"with InstanceMetadataTags={value!r}"),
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
