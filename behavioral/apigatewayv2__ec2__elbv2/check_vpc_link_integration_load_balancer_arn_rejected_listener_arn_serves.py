"""vpc-link-integration-load-balancer-arn-rejected-listener-arn-serves."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-link-integration-load-balancer-arn-rejected-listener-arn-serves"
GROUP = "private-integrations"
SERVICES = ["apigatewayv2", "ec2", "elbv2"]

_PROVISION_WAIT_S = 900.0
_CIDR = "10.73.0.0/16"
_SUBNET_CIDRS = ("10.73.1.0/24", "10.73.2.0/24")


def _drop(undo, *gone_codes):
    """A teardown that treats only ``gone_codes`` as already deleted; anything else raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an acceptance raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {result!r}")


def _deadline(ctx, want_s):
    return time.monotonic() + min(want_s, max(30.0, ctx.time_left() - 240.0))


def _retry_dependency(fn, what, attempts=10):
    """Run ``fn`` again while network interfaces still release (DependencyViolation)."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 30.0)
    raise AssertionError(f"{what} still had dependents after {attempts} attempts")


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(ctx, url):
    """(status, body text) of one unsigned GET."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except OSError as exc:  # a connection reset while the route propagates
        return None, repr(exc)


def _vpc_link_gone(agw, link_id, deadline):
    """Poll until the VPC link no longer exists."""
    while True:
        try:
            status = agw.get_vpc_link(VpcLinkId=link_id)["VpcLinkStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"VPC link still {status!r} at its deletion deadline")
        time.sleep(2)


def _delete_vpc_link(agw, link_id, wait_s=600.0):
    try:
        agw.delete_vpc_link(VpcLinkId=link_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _vpc_link_gone(agw, link_id, time.monotonic() + wait_s)


def _delete_alb(elbv2, alb_arn):
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=alb_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[alb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _two_zones(ec2):
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"a load balancer needs two zones; the Region offers {zones!r}"
    return zones[:2]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A VPC_LINK private integration whose IntegrationUri is the load balancer's ARN is refused,
    and the same integration naming the load balancer's listener ARN serves the listener's own
    fixed response through the HTTP API.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-private.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    agw = ctx.client("apigatewayv2")
    label = ctx.unique_name("sim2real-xsvc-lnk-")

    def ec2_tags(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label},
                                                {"Key": "sim2real", "Value": CHECK}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=ec2_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_drop(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id), "VPC"),
                         "InvalidVpcID.NotFound"))
    subnet_ids = []
    for zone, cidr in zip(_two_zones(ec2), _SUBNET_CIDRS):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                                TagSpecifications=ec2_tags("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_drop(
            lambda s=sid: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s), "subnet"),
            "InvalidSubnetID.NotFound"))
        subnet_ids.append(sid)
    sg_id = ec2.create_security_group(
        GroupName=label, Description="sim2real private integration", VpcId=vpc_id,
        TagSpecifications=ec2_tags("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_drop(
        lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=sg_id), "group"),
        "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                        "IpRanges": [{"CidrIp": _CIDR}]}],
    )

    alb_arn = elbv2.create_load_balancer(
        Name=label[:32].rstrip("-"), Subnets=subnet_ids, SecurityGroups=[sg_id],
        Scheme="internal", Type="application", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_alb(elbv2, alb_arn))
    body_marker = ctx.unique_name("fixed-")
    listener_arn = elbv2.create_listener(
        LoadBalancerArn=alb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "200", "ContentType": "text/plain", "MessageBody": body_marker}}],
    )["Listeners"][0]["ListenerArn"]

    link_id = agw.create_vpc_link(Name=label, SubnetIds=subnet_ids, SecurityGroupIds=[sg_id],
                                  Tags={"sim2real": CHECK})["VpcLinkId"]
    ctx.on_cleanup(lambda: _delete_vpc_link(agw, link_id))

    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[alb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    deadline = _deadline(ctx, _PROVISION_WAIT_S)
    while (link := agw.get_vpc_link(VpcLinkId=link_id))["VpcLinkStatus"] != "AVAILABLE":
        assert link["VpcLinkStatus"] == "PENDING", f"VPC link reached {link!r}"
        assert time.monotonic() < deadline, f"VPC link still {link['VpcLinkStatus']!r}"
        time.sleep(2)

    api = agw.create_api(Name=label, ProtocolType="HTTP", Tags={"sim2real": CHECK})
    api_id, endpoint = api["ApiId"], api["ApiEndpoint"]
    ctx.on_cleanup(_drop(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    def integrate(uri):
        return agw.create_integration(
            ApiId=api_id, IntegrationType="HTTP_PROXY", IntegrationMethod="GET",
            ConnectionType="VPC_LINK", ConnectionId=link_id, IntegrationUri=uri,
            PayloadFormatVersion="1.0",
        )

    code, message = _refusal(lambda: integrate(alb_arn))
    assert code == "BadRequestException", f"a load balancer ARN was refused with {code!r}: {message!r}"
    assert message == (
        "For VpcLink VPC_LINK, integration uri should be a valid ELB listener ARN or a valid "
        "Cloud Map service ARN."
    ), f"the refusal's message was {message!r}"
    pages = agw.get_integrations(ApiId=api_id)
    assert pages.get("Items", []) == [], f"the refused call left integrations {pages['Items']!r}"

    integration = integrate(listener_arn)
    assert (integration["ConnectionType"], integration["IntegrationUri"]) == (
        "VPC_LINK", listener_arn), f"the integration was stored as {integration!r}"
    agw.create_route(ApiId=api_id, RouteKey="GET /svc",
                     Target=f"integrations/{integration['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True,
                     Tags={"sim2real": CHECK})

    url = f"{ctx.stage_url(endpoint, '$default')}/svc"
    deadline = _deadline(ctx, 240.0)
    while True:
        status, text = _get(ctx, url)
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (status, text) == (200, body_marker), (
        f"GET /svc through the VPC link answered {status!r} {text[:300]!r}, "
        "expected the listener's fixed response"
    )
    listed = [i["IntegrationUri"] for i in agw.get_integrations(ApiId=api_id)["Items"]]
    assert listed == [listener_arn], f"the API's integrations name {len(listed)} URI(s)"

    # The link is deleted here, not only in cleanup: its release outlasts the cleanup budget.
    agw.delete_api(ApiId=api_id)
    for verb, call in (("read", lambda: agw.get_api(ApiId=api_id)),
                       ("update", lambda: agw.update_api(ApiId=api_id, Description="gone"))):
        code, message = _refusal(call)
        assert code == "NotFoundException", (
            f"a {verb} of the deleted API answered {code!r}, expected NotFoundException"
        )
        assert message.startswith("Invalid API identifier specified") and api_id in message, (
            f"a {verb} of the deleted API answered {message!r}, expected the invalid-identifier "
            "message naming the deleted API"
        )
    _delete_vpc_link(agw, link_id, wait_s=max(60.0, ctx.time_left() - 200.0))
    _delete_alb(elbv2, alb_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
