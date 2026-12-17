"""cloud-map-private-integration-routes-only-to-healthy-instances."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloud-map-private-integration-routes-only-to-healthy-instances"
GROUP = "private-integration"
SERVICES = ["apigatewayv2", "servicediscovery"]

_TAG = {"sim2real": "cloud-map-healthy-routing"}
_EC2_TAGS = [{"Key": "sim2real", "Value": "cloud-map-healthy-routing"}]
_PORTS = (8080, 8081)
_ROUTE_PATH = "/whoami"
_STEP_WAIT_S = 300
_BACKEND = r"""#!/bin/bash
cat > /opt/whoami.py <<'PY'
import http.server, json, threading
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"port": self.server.server_port, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
servers = [http.server.ThreadingHTTPServer(("0.0.0.0", p), Handler) for p in (8080, 8081)]
threading.Thread(target=servers[1].serve_forever, daemon=True).start()
servers[0].serve_forever()
PY
nohup python3 /opt/whoami.py >/dev/null 2>&1 &
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's own not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern: str, what: str) -> str:
    """Return ``value`` after asserting it is a string that fully matches ``pattern``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} does not match {pattern}")
    return value


def _deadline(ctx, wait_s: float) -> float:
    left = ctx.time_left()
    if left is not None:
        wait_s = min(wait_s, max(30.0, left - 120.0))
    return time.monotonic() + wait_s


def _wait_operation(sd, operation_id: str, wait_s: float = 180.0) -> dict:
    """Poll a Cloud Map operation to SUCCESS; FAIL or the deadline raises."""
    end = time.monotonic() + wait_s
    while True:
        op = sd.get_operation(OperationId=operation_id)["Operation"]
        if op["Status"] == "SUCCESS":
            return op
        if op["Status"] == "FAIL":
            raise AssertionError(f"Cloud Map operation {op['Type']} failed: {op.get('ErrorCode')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"Cloud Map operation {op['Type']} still {op['Status']!r}")
        time.sleep(2)


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(ctx, url: str):
    """(status, body) of one unsigned GET; status None when the connection itself fails."""
    try:
        with urllib.request.urlopen(url, timeout=15, context=_tls(ctx.http_verify)) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    except OSError as exc:
        return None, repr(exc)
    try:
        return status, json.loads(raw.decode() or "null")
    except ValueError:
        return status, raw.decode(errors="replace")


def _served_port(ctx, url: str):
    """The backend port that answered, or None for any other answer."""
    status, body = _get(ctx, url)
    if status == 200 and isinstance(body, dict):
        assert body.get("path") == _ROUTE_PATH, f"the backend saw path {body.get('path')!r}"
        return body.get("port")
    return None


def _until_port(ctx, url: str, port: int, what: str) -> None:
    """Send GETs until ``port`` answers one; raise at the deadline naming what did answer."""
    end = _deadline(ctx, _STEP_WAIT_S)
    seen = []
    while True:
        got = _served_port(ctx, url)
        if got == port:
            return
        seen.append(got)
        if time.monotonic() > end:
            raise AssertionError(f"{what}: port {port} never answered; last answers {seen[-8:]!r}")
        time.sleep(2)


def _until_only(ctx, url: str, port: int, run: int, what: str) -> None:
    """Send GETs until ``run`` consecutive ones are answered by ``port`` alone."""
    end = _deadline(ctx, _STEP_WAIT_S)
    streak, seen = 0, []
    while True:
        got = _served_port(ctx, url)
        streak = streak + 1 if got == port else 0
        seen.append(got)
        if streak >= run:
            return
        if time.monotonic() > end:
            raise AssertionError(f"{what}: never {run} answers in a row from port {port}; "
                                 f"last answers {seen[-12:]!r}")
        time.sleep(1)


def _healthy_ids(sd, namespace: str, service: str) -> list:
    found = sd.discover_instances(NamespaceName=namespace, ServiceName=service,
                                  HealthStatus="HEALTHY")["Instances"]
    return sorted(i["InstanceId"] for i in found)


def _until_healthy_ids(sd, namespace: str, service: str, want: list) -> None:
    end = time.monotonic() + 120
    while True:
        got = _healthy_ids(sd, namespace, service)
        if got == want:
            return
        if time.monotonic() > end:
            raise AssertionError(f"DiscoverInstances HEALTHY returned {got!r}, expected {want!r}")
        time.sleep(2)


def _network(ctx, ec2):
    """A VPC with two subnets in zones offering t3.micro; every teardown registered."""
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _EC2_TAGS}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _delete_vpc(ec2, vpc), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"fewer than two available zones offer t3.micro: {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.71.{index}.0/24",
                                   AvailabilityZone=zone, TagSpecifications=[
                                       {"ResourceType": "subnet", "Tags": _EC2_TAGS}],
                                   )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=subnet: _delete_subnet(ec2, s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(subnet)
    return vpc, subnets


def _delete_vpc(ec2, vpc: str) -> None:
    ec2.delete_vpc(VpcId=vpc)


def _delete_subnet(ec2, subnet: str) -> None:
    """Delete ``subnet``, waiting out interfaces a deleted VPC link is still releasing."""
    delay = 2.0
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 40.0)


def _delete_group(ec2, group: str) -> None:
    delay = 2.0
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=group)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 40.0)


def _security_group(ctx, ec2, vpc: str, label: str) -> str:
    group = ec2.create_security_group(
        GroupName=ctx.unique_name(f"sim2real-xsvc-{label}-"), Description=f"sim2real {label}",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": _EC2_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _delete_group(ec2, group), "InvalidGroup.NotFound"))
    return group


def _terminate(ec2, instance: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _delete_vpc_link(agw, link: str) -> None:
    agw.delete_vpc_link(VpcLinkId=link)
    end = time.monotonic() + 420
    while True:
        try:
            agw.get_vpc_link(VpcLinkId=link)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("the VPC link was still present 420 s after its delete")
        time.sleep(2)


def _wait_vpc_link(agw, link: str) -> None:
    end = time.monotonic() + 600
    while True:
        status = agw.get_vpc_link(VpcLinkId=link)["VpcLinkStatus"]
        if status == "AVAILABLE":
            return
        assert status != "FAILED", "the VPC link reached FAILED"
        if time.monotonic() > end:
            raise AssertionError(f"the VPC link was still {status!r} after 600 s")
        time.sleep(2)


def _delete_namespace(sd, namespace_id: str) -> None:
    _wait_operation(sd, sd.delete_namespace(Id=namespace_id)["OperationId"])


def _deregister(sd, service_id: str, instance_id: str) -> None:
    _wait_operation(sd, sd.deregister_instance(ServiceId=service_id,
                                               InstanceId=instance_id)["OperationId"])


@tags("axis:negative-delivery", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An HTTP API private integration with a Cloud Map service sends requests only to instances
    DiscoverInstances reports healthy: a newly registered instance starts receiving them, one
    marked UNHEALTHY converges to receiving none, and it is served again once healthy.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-private.html
    Reference: https://docs.aws.amazon.com/cloud-map/latest/api/API_DiscoverInstances.html
    """
    ec2 = ctx.client("ec2")
    agw = ctx.client("apigatewayv2")
    sd = ctx.client("servicediscovery")
    ssm = ctx.client("ssm")

    vpc, subnets = _network(ctx, ec2)
    link_group = _security_group(ctx, ec2, vpc, "link")
    backend_group = _security_group(ctx, ec2, vpc, "backend")
    ec2.authorize_security_group_ingress(GroupId=backend_group, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": _PORTS[0], "ToPort": _PORTS[1],
        "UserIdGroupPairs": [{"GroupId": link_group}]}])

    image = ssm.get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64",
    )["Parameter"]["Value"]
    launched = ec2.run_instances(
        ImageId=image, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnets[0],
        SecurityGroupIds=[backend_group], UserData=_BACKEND,
        TagSpecifications=[{"ResourceType": "instance", "Tags": _EC2_TAGS},
                           {"ResourceType": "volume", "Tags": _EC2_TAGS}],
    )["Instances"][0]
    instance = launched["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance), "InvalidInstanceID.NotFound"))
    address = launched["PrivateIpAddress"]

    link = agw.create_vpc_link(Name=ctx.unique_name("sim2real-xsvc-cmap-"), SubnetIds=subnets,
                               SecurityGroupIds=[link_group], Tags=_TAG)["VpcLinkId"]
    _shaped(link, r"[a-z0-9]{6}", "VpcLinkId")
    ctx.on_cleanup(_teardown(lambda: _delete_vpc_link(agw, link), "NotFoundException"))

    ns_name = ctx.unique_name("sim2real-xsvc-cmap-")
    created = _wait_operation(sd, sd.create_http_namespace(
        Name=ns_name, CreatorRequestId=ns_name, Tags=[{"Key": "sim2real", "Value": "cmap"}],
    )["OperationId"])
    namespace_id = _shaped(created["Targets"]["NAMESPACE"], r"ns-[a-z0-9]{16}", "namespace id")
    ctx.on_cleanup(_teardown(lambda: _delete_namespace(sd, namespace_id), "NamespaceNotFound"))
    http_name = sd.get_namespace(Id=namespace_id)["Namespace"]["Properties"]["HttpProperties"][
        "HttpName"]
    svc_name = ctx.unique_name("sim2real-whoami-")
    service = sd.create_service(Name=svc_name, NamespaceId=namespace_id,
                                HealthCheckCustomConfig={},
                                Tags=[{"Key": "sim2real", "Value": "cmap"}])["Service"]
    service_id = _shaped(service["Id"], r"srv-[a-z0-9]{16}", "service id")
    service_arn = _shaped(service["Arn"], rf"arn:aws:servicediscovery:{re.escape(ctx.region)}:"
                          rf"\d{{12}}:service/srv-[a-z0-9]{{16}}", "service ARN")
    assert service_arn == (f"arn:aws:servicediscovery:{ctx.region}:{ctx.account}:service/"
                           f"{service_id}"), "the service ARN names another account or service id"
    ctx.on_cleanup(_teardown(lambda: sd.delete_service(Id=service_id), "ServiceNotFound"))

    first, second = (f"port-{p}" for p in _PORTS)
    _wait_operation(sd, sd.register_instance(
        ServiceId=service_id, InstanceId=first,
        Attributes={"AWS_INSTANCE_IPV4": address, "AWS_INSTANCE_PORT": str(_PORTS[0])},
    )["OperationId"])
    ctx.on_cleanup(_teardown(lambda: _deregister(sd, service_id, first), "InstanceNotFound",
                             "ServiceNotFound"))

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-cmap-"), ProtocolType="HTTP",
                         Tags=_TAG)
    api_id = _shaped(api["ApiId"], r"[a-z0-9]{10}", "ApiId")
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    _wait_vpc_link(agw, link)
    integration = agw.create_integration(
        ApiId=api_id, IntegrationType="HTTP_PROXY", IntegrationMethod="GET",
        ConnectionType="VPC_LINK", ConnectionId=link, IntegrationUri=service_arn,
        PayloadFormatVersion="1.0",
    )["IntegrationId"]
    _shaped(integration, r"[a-z0-9]{7}", "IntegrationId")
    agw.create_route(ApiId=api_id, RouteKey=f"GET {_ROUTE_PATH}",
                     Target=f"integrations/{integration}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    url = ctx.stage_url(api["ApiEndpoint"], "$default") + _ROUTE_PATH

    # Only the first instance is registered: once the backend boots, it serves every request.
    _until_only(ctx, url, _PORTS[0], 5, "with one instance registered")

    _wait_operation(sd, sd.register_instance(
        ServiceId=service_id, InstanceId=second,
        Attributes={"AWS_INSTANCE_IPV4": address, "AWS_INSTANCE_PORT": str(_PORTS[1])},
    )["OperationId"])
    ctx.on_cleanup(_teardown(lambda: _deregister(sd, service_id, second), "InstanceNotFound",
                             "ServiceNotFound"))
    _until_port(ctx, url, _PORTS[1], "after the second instance registered")

    sd.update_instance_custom_health_status(ServiceId=service_id, InstanceId=first,
                                            Status="UNHEALTHY")
    _until_healthy_ids(sd, http_name, svc_name, [second])
    # The health change reaches the API's request routers eventually, not all at once: grade
    # convergence to a long run of requests that only the healthy instance answers.
    _until_only(ctx, url, _PORTS[1], 30, "after the first instance turned UNHEALTHY")

    sd.update_instance_custom_health_status(ServiceId=service_id, InstanceId=first,
                                            Status="HEALTHY")
    _until_healthy_ids(sd, http_name, svc_name, sorted([first, second]))
    _until_port(ctx, url, _PORTS[0], "after the first instance turned HEALTHY again")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
