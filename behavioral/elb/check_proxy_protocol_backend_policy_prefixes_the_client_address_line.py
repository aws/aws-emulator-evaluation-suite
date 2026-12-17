"""proxy-protocol-backend-policy-prefixes-the-client-address-line."""
from __future__ import annotations

import base64
import http.client
import ipaddress
import re
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "proxy-protocol-backend-policy-prefixes-the-client-address-line"
GROUP = "data-plane"
SERVICES = ["elb"]

_INSTANCE_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_IN_SERVICE_WAIT_S = 480
_SERVE_WAIT_S = 300
_POLICY_WAIT_S = 240
_ENI_RELEASE_S = 300
_BACKEND_PORT = 80

# The backend answers every request with the first line of the bytes the load balancer sent it.
_FIRST_LINE_SERVER = """\
import socketserver


class FirstLine(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        seen = b""
        try:
            while b"\\r\\n\\r\\n" not in seen and len(seen) < 16384:
                part = self.request.recv(2048)
                if not part:
                    break
                seen += part
        except OSError:
            pass
        if not seen:
            return
        body = seen.split(b"\\r\\n", 1)[0] + b"\\n"
        head = b"HTTP/1.1 200 OK\\r\\nContent-Type: text/plain\\r\\nConnection: close\\r\\n"
        self.request.sendall(head + b"Content-Length: %d\\r\\n\\r\\n" % len(body) + body)


socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
socketserver.ThreadingTCPServer(("", 80), FirstLine).serve_forever()
"""

_USER_DATA = (
    "#!/bin/bash\n"
    "cat > /opt/first_line.py <<'PYEOF'\n"
    f"{_FIRST_LINE_SERVER}"
    "PYEOF\n"
    "nohup python3 /opt/first_line.py >/dev/null 2>&1 &\n"
)


class _Untouched(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _gone_ok(fn, *gone):
    """Run one teardown step; only the named not-found codes mean it was already deleted."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _wait_for(read, ready, *, timeout_s, what, pause=2.0, slowest=2.0):
    """Read until ``ready(value)``, backing off from ``pause``; raise naming the last value."""
    end = time.monotonic() + timeout_s
    value = None
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {timeout_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(slowest, pause * 1.5)


def _bounded(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _first_line(ctx, dns, path):
    """``(status, body)`` of a GET through the load balancer, ``(None, why)`` until it serves."""
    url, extra = ctx.endpoint_route(f"http://{dns}{path}")
    opener = urllib.request.build_opener(_Untouched)
    try:
        with opener.open(urllib.request.Request(url, headers=extra), timeout=15) as resp:
            return resp.status, resp.read().decode("latin-1").rstrip("\n")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("latin-1")
    except (OSError, http.client.HTTPException) as exc:
        return None, type(exc).__name__


def _sticky_read(ctx, dns, path, predicate, *, timeout_s, what):
    """The body once three answers in a row satisfy ``predicate``: every node has converged."""
    streak = []

    def read():
        status, body = _first_line(ctx, dns, path)
        if status == 200 and predicate(body):
            streak.append(body)
        else:
            streak.clear()
        return status, body

    _wait_for(read, lambda _v: len(streak) >= 3, timeout_s=_bounded(ctx, timeout_s), what=what)
    return streak[-1]


def _backend_policies(elb, name):
    desc = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]
    return desc["BackendServerDescriptions"]


def _security_group(ctx, ec2, vpc_id, purpose):
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-pp-"), Description=f"sim2real {purpose}",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]

    def drop():
        # A deleted load balancer releases its network interfaces after the delete returns.
        _wait_for(lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [group]}])["NetworkInterfaces"],
            lambda enis: not enis, timeout_s=_ENI_RELEASE_S, what=f"interfaces off {group}",
            slowest=10.0)
        _gone_ok(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound")

    ctx.on_cleanup(drop)
    return group


def _launch_backend(ctx, ec2, subnet, group):
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    made = ec2.run_instances(
        ImageId=image, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
        UserData=base64.b64encode(_USER_DATA.encode()).decode(),
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [group],
                            "AssociatePublicIpAddress": False}],
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": t, "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-pp-")}]}
            for t in ("instance", "volume")],
    )
    iid = made["Instances"][0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"RunInstances returned instance id {iid!r}"

    def terminate():
        _gone_ok(lambda: ec2.terminate_instances(InstanceIds=[iid]),
                 "InvalidInstanceID.NotFound")
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ctx.on_cleanup(terminate)
    return iid


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A ProxyProtocol backend policy makes a TCP listener send a PROXY TCP4 line before the bytes.

    The line carries the caller's address and the listener port; clearing the policy removes it.
    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/enable-proxy-protocol.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of {net.availability_zones!r} offers {_INSTANCE_TYPE}"
    subnet = net.subnets[zones[0]]
    callers = [ipaddress.ip_network(c) for c in ctx.ingress_cidrs()]

    front = _security_group(ctx, ec2, net.vpc_id, "load balancer front, runner only")
    ec2.authorize_security_group_ingress(GroupId=front, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": str(c)} for c in callers]}])
    back = _security_group(ctx, ec2, net.vpc_id, "backend, load balancer only")
    ec2.authorize_security_group_ingress(GroupId=back, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": _BACKEND_PORT, "ToPort": _BACKEND_PORT,
        "UserIdGroupPairs": [{"GroupId": front}]}])

    iid = _launch_backend(ctx, ec2, subnet, back)

    name = ctx.unique_name("sim2real-pp-")
    dns = elb.create_load_balancer(
        LoadBalancerName=name, Subnets=[subnet], SecurityGroups=[front],
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 80,
                    "InstanceProtocol": "TCP", "InstancePort": _BACKEND_PORT}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DNSName"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: elb.delete_load_balancer(LoadBalancerName=name),
                                    "LoadBalancerNotFound"))
    labels = dns.split(".")
    assert re.fullmatch(rf"{re.escape(name)}-[0-9]+", labels[0]) and labels[1:3] == [
        ctx.region, "elb"], f"CreateLoadBalancer returned DNS name {dns!r}"
    assert not (p := ctx.published_url_mismatch(f"http://{dns}", labels=(ctx.region, "elb"))), p
    elb.configure_health_check(LoadBalancerName=name, HealthCheck={
        "Target": f"TCP:{_BACKEND_PORT}", "Interval": 10, "Timeout": 5,
        "UnhealthyThreshold": 2, "HealthyThreshold": 2})
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    elb.register_instances_with_load_balancer(LoadBalancerName=name,
                                              Instances=[{"InstanceId": iid}])
    _wait_for(lambda: elb.describe_instance_health(LoadBalancerName=name)["InstanceStates"],
              lambda s: [x["State"] for x in s] == ["InService"],
              timeout_s=_bounded(ctx, _IN_SERVICE_WAIT_S), what="backend InService", slowest=10.0)

    # Without a backend policy the TCP listener passes the caller's bytes through untouched.
    path = f"/{ctx.unique_name('first-line-')}"
    plain = f"GET {path} HTTP/1.1"
    before = _sticky_read(ctx, dns, path, lambda b: b.startswith("GET "),
                          timeout_s=_SERVE_WAIT_S, what="plain answers through the listener")
    assert before == plain, f"without the policy the backend first read {before!r}, not {plain!r}"
    assert _backend_policies(elb, name) == [], "a backend policy exists before one was set"

    policy = ctx.unique_name("sim2real-proxy-")
    elb.create_load_balancer_policy(
        LoadBalancerName=name, PolicyName=policy, PolicyTypeName="ProxyProtocolPolicyType",
        PolicyAttributes=[{"AttributeName": "ProxyProtocol", "AttributeValue": "true"}])
    elb.set_load_balancer_policies_for_backend_server(
        LoadBalancerName=name, InstancePort=_BACKEND_PORT, PolicyNames=[policy])
    attached = _backend_policies(elb, name)
    assert attached == [{"InstancePort": _BACKEND_PORT, "PolicyNames": [policy]}], attached

    header = _sticky_read(ctx, dns, path, lambda b: b.startswith("PROXY "),
                          timeout_s=_POLICY_WAIT_S, what="PROXY lines at the backend")
    fields = header.split(" ")
    assert len(fields) == 6 and fields[:2] == ["PROXY", "TCP4"], (
        f"the backend first read {header!r}, not a PROXY TCP4 line of six fields")
    source, proxy, source_port, proxy_port = fields[2:]
    assert any(ipaddress.ip_address(source) in c for c in callers), (
        f"PROXY source {source!r} is outside the caller ranges {[str(c) for c in callers]!r}")
    assert ipaddress.ip_address(proxy) in ipaddress.ip_network(net.cidr), (
        f"PROXY destination {proxy!r} is not a private address of the VPC {net.cidr!r}")
    assert source_port.isdigit() and 0 < int(source_port) < 65536, f"source port {source_port!r}"
    assert proxy_port == "80", f"PROXY destination port {proxy_port!r}, expected the listener's 80"

    # Clearing the port's policies restores the untouched stream.
    elb.set_load_balancer_policies_for_backend_server(
        LoadBalancerName=name, InstancePort=_BACKEND_PORT, PolicyNames=[])
    cleared = _backend_policies(elb, name)
    assert cleared == [], f"after clearing the port ELB still lists {cleared!r}"
    after = _sticky_read(ctx, dns, path, lambda b: not b.startswith("PROXY "),
                         timeout_s=_POLICY_WAIT_S, what="plain answers after clearing")
    assert after == plain, f"after clearing the policy the backend first read {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
