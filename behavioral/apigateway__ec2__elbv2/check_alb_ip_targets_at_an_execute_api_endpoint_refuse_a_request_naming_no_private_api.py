"""alb-ip-targets-at-an-execute-api-endpoint-refuse-a-request-naming-no-private-api."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alb-ip-targets-at-an-execute-api-endpoint-refuse-a-request-naming-no-private-api"
GROUP = "private-endpoints"
SERVICES = ["apigateway", "ec2", "elbv2"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_BODY = '{"served":"private-api"}'


def _poll_until(probe, predicate, *, timeout_s, interval_s, desc):
    """Poll ``probe()`` until ``predicate`` holds; raise with the last value when time runs out."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timed out waiting for {desc}; last observed: {last!r}")


def _get(ctx, url: str, headers: dict[str, str]):
    """(status, body) of a GET through ``ctx.endpoint_route``; None when nothing answers."""
    target, route = ctx.endpoint_route(url)
    request = urllib.request.Request(target, headers={**route, **headers})
    try:
        with urllib.request.urlopen(request, timeout=15) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def _retry_on(codes, attempts, call):
    """Run ``call``; a ClientError whose code is in ``codes`` backs off and retries, bounded."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(20.0, 2.0 * 2**attempt))
    return None


def _ignore(codes, call):
    """A teardown that treats an already-deleted resource as done."""

    def run_undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _security_group(ctx, ec2, vpc_id: str, purpose: str, permission: dict) -> str:
    """A tagged group admitting only ``permission``; deleted once no ENI holds it."""
    name = ctx.unique_name("sim2real-alb-vpce-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description=purpose,
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(
        _ignore(
            ("InvalidGroup.NotFound",),
            lambda: _retry_on(
                ("DependencyViolation",), 36, lambda: ec2.delete_security_group(GroupId=sg_id)
            ),
        )
    )
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[permission])
    return sg_id


def _execute_api_endpoint(ctx, ec2, vpc_id: str, subnet_ids: list[str], sg_id: str):
    """An execute-api interface endpoint without private DNS; returns its id and ENI addresses."""
    service = f"com.amazonaws.{ctx.region}.execute-api"
    vpce_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=vpc_id,
        ServiceName=service,
        SubnetIds=subnet_ids,
        SecurityGroupIds=[sg_id],
        PrivateDnsEnabled=False,
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _TAG}],
    )["VpcEndpoint"]["VpcEndpointId"]

    def state() -> str:
        try:
            rows = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return "deleted"
            raise
        return rows[0]["State"].lower() if rows else "deleted"

    def delete() -> None:
        ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
        _poll_until(state, lambda s: s == "deleted", timeout_s=600, interval_s=10, desc="endpoint gone")

    ctx.on_cleanup(delete, holds_earlier=True)
    final = _poll_until(
        state, lambda s: s in ("available", "failed"), timeout_s=600, interval_s=10, desc="endpoint"
    )
    assert final == "available", f"the execute-api endpoint ended {final!r}, expected 'available'"
    enis = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"][0][
        "NetworkInterfaceIds"
    ]
    rows = ec2.describe_network_interfaces(NetworkInterfaceIds=enis)["NetworkInterfaces"]
    addresses = sorted(row["PrivateIpAddress"] for row in rows)
    assert len(addresses) == len(subnet_ids), (
        f"the endpoint has {len(addresses)} interface address(es) for {len(subnet_ids)} subnets"
    )
    return vpce_id, addresses


def _private_api(ctx, vpce_id: str) -> str:
    """A PRIVATE REST API on the endpoint whose GET / is a MOCK answering ``_BODY``; deployed."""
    apigw = ctx.client("apigateway")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "execute-api:Invoke",
                "Resource": "execute-api:/*",
                "Condition": {"StringEquals": {"aws:SourceVpce": vpce_id}},
            }
        ],
    }
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-alb-privapi-"),
        endpointConfiguration={"types": ["PRIVATE"], "vpcEndpointIds": [vpce_id]},
        policy=json.dumps(policy),
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(
        _ignore(
            ("NotFoundException",),
            lambda: _retry_on(
                ("TooManyRequestsException",), 8, lambda: apigw.delete_rest_api(restApiId=api_id)
            ),
        )
    )
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id,
        resourceId=root,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id,
        resourceId=root,
        httpMethod="GET",
        statusCode="200",
        responseTemplates={"application/json": _BODY},
    )
    apigw.create_deployment(restApiId=api_id, stageName="v1")
    return api_id


def _alb_to_addresses(ctx, vpc_id: str, subnet_ids: list[str], alb_sg: str, addresses):
    """An internet-facing ALB whose HTTP:80 listener forwards to HTTPS:443 IP targets ``addresses``.

    The health check accepts 200-499: API Gateway answers a request naming no API with 403.
    """
    elbv2 = ctx.client("elbv2")
    tg_arn = elbv2.create_target_group(
        Name=ctx.unique_name("sim2real-vpce-tg-"),
        Protocol="HTTPS",
        Port=443,
        VpcId=vpc_id,
        TargetType="ip",
        HealthCheckProtocol="HTTPS",
        HealthCheckPath="/",
        HealthCheckIntervalSeconds=10,
        HealthyThresholdCount=2,
        UnhealthyThresholdCount=2,
        Matcher={"HttpCode": "200-499"},
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(
        _ignore(
            ("TargetGroupNotFound",),
            lambda: _retry_on(
                ("ResourceInUse",), 10, lambda: elbv2.delete_target_group(TargetGroupArn=tg_arn)
            ),
        )
    )
    alb_arn = elbv2.create_load_balancer(
        Name=ctx.unique_name("sim2real-vpce-alb-"),
        Subnets=subnet_ids,
        SecurityGroups=[alb_sg],
        Scheme="internet-facing",
        Type="application",
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(
        _ignore(
            ("LoadBalancerNotFound",),
            lambda: elbv2.delete_load_balancer(LoadBalancerArn=alb_arn),
        )
    )
    elbv2.register_targets(
        TargetGroupArn=tg_arn, Targets=[{"Id": ip, "Port": 443} for ip in addresses]
    )
    elbv2.create_listener(
        LoadBalancerArn=alb_arn,
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )
    _poll_until(
        lambda: elbv2.describe_load_balancers(LoadBalancerArns=[alb_arn])["LoadBalancers"][0][
            "State"
        ]["Code"],
        lambda s: s == "active",
        timeout_s=420,
        interval_s=10,
        desc="ALB active",
    )
    states = _poll_until(
        lambda: sorted(
            (d["Target"]["Id"], d["TargetHealth"]["State"])
            for d in elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
        ),
        lambda rows: [s for _, s in rows] == ["healthy"] * len(addresses),
        timeout_s=300,
        interval_s=10,
        desc="endpoint address targets healthy",
    )
    assert [ip for ip, _ in states] == list(addresses), "the target group lists other targets"
    return elbv2.describe_load_balancers(LoadBalancerArns=[alb_arn])["LoadBalancers"][0]["DNSName"]


def _stack(ctx):
    """The ALB, its endpoint-address targets and the private API; returns (alb DNS, api id)."""
    ec2 = ctx.client("ec2")
    network = ctx.network()
    subnet_ids = network.subnet_ids[:2]
    assert len(subnet_ids) == 2, f"the network has {len(subnet_ids)} public subnet(s), need 2"
    alb_sg = _security_group(
        ctx,
        ec2,
        network.vpc_id,
        "alb ingress from the runner",
        {
            "IpProtocol": "tcp",
            "FromPort": 80,
            "ToPort": 80,
            "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()],
        },
    )
    vpce_sg = _security_group(
        ctx,
        ec2,
        network.vpc_id,
        "execute-api endpoint ingress from the alb",
        {
            "IpProtocol": "tcp",
            "FromPort": 443,
            "ToPort": 443,
            "UserIdGroupPairs": [{"GroupId": alb_sg}],
        },
    )
    vpce_id, addresses = _execute_api_endpoint(ctx, ec2, network.vpc_id, subnet_ids, vpce_sg)
    api_id = _private_api(ctx, vpce_id)
    dns = _alb_to_addresses(ctx, network.vpc_id, subnet_ids, alb_sg, addresses)
    return dns, api_id


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An ALB forwarding to the private addresses of an execute-api VPC endpoint passes on API
    Gateway's 403 Forbidden for a request that names no private API, while the named one is served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-private-api-test-invoke-url.html
    """
    dns, api_id = _stack(ctx)
    served = _poll_until(
        lambda: _get(ctx, f"http://{dns}/v1/", {"x-apigw-api-id": api_id}),
        lambda r: r is not None and r[0] == 200,
        timeout_s=120,
        interval_s=10,
        desc="the private API answering through the ALB",
    )
    assert served == (200, _BODY), f"the named private API answered {served!r}, expected 200 {_BODY}"
    refused = _poll_until(
        lambda: _get(ctx, f"http://{dns}/v1/", {}),
        lambda r: r is not None and r[0] < 500,
        timeout_s=60,
        interval_s=2,
        desc="API Gateway's answer to a request naming no private API",
    )
    status, body = refused
    try:
        answer = json.loads(body)
    except ValueError:
        answer = body
    assert (status, answer) == (403, {"message": "Forbidden"}), (
        f"a request naming no private API answered {status} {body!r}, "
        'expected 403 {"message":"Forbidden"}'
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
