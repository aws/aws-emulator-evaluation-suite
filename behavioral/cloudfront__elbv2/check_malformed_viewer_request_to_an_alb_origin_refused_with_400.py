"""malformed-viewer-request-to-an-alb-origin-refused-with-400."""
from __future__ import annotations

import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "malformed-viewer-request-to-an-alb-origin-refused-with-400"
GROUP = "origin-http-conformance"
SERVICES = ["cloudfront", "elbv2"]

#: The CloudFront control plane is signed in us-east-1; the load balancer lives in ctx.region.
CF_REGION = "us-east-1"
#: AWS managed cache policy CachingDisabled, so every well-formed request reaches the origin.
CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
ORIGIN_FACING_LIST = "com.amazonaws.global.cloudfront.origin-facing"
#: The listener's only answer: a refusal whose body proves the load balancer produced it.
ORIGIN_BODY = "sim2real-alb-fixed-refusal-7c41"
ORIGIN_ID = "alb-origin"


def _gone_ok(undo, *not_found):
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in not_found:
            return
        raise


def _backoff_until(ctx, probe, done, what, *, reserve_s=120.0):
    """Probe until ``done(result)``; starts at 2 s and backs off, bounded by the check's time left."""
    pause = 2.0
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        left = ctx.time_left()
        if left is not None and left < reserve_s + pause:
            raise AssertionError(f"gave up waiting for {what}; last observation {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)


def _http(addr, raw: bytes, *, timeout_s=45.0):
    """Send ``raw`` on a fresh TCP connection and read until the peer closes: (status, headers, body)."""
    chunks = []
    with socket.create_connection(addr, timeout=timeout_s) as sock:
        sock.sendall(raw)
        try:
            while True:
                piece = sock.recv(65536)
                if not piece:
                    break
                chunks.append(piece)
        except socket.timeout:
            pass
    data = b"".join(chunks)
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2) if lines and lines[0] else []
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return status, headers, body.decode("utf-8", "replace")


def _retire_distribution(ctx, cf, dist_id):
    """Disable the distribution, wait until that deploys, then delete it; gone already is fine."""
    try:
        cfg = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config, etag = cfg["DistributionConfig"], cfg["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 1500.0) - 60.0)
    pause = 2.0
    while cf.get_distribution(Id=dist_id)["Distribution"]["Status"] != "Deployed":
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution {dist_id} never finished deploying its disable")
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    etag = cf.get_distribution(Id=dist_id)["ETag"]
    _gone_ok(lambda: cf.delete_distribution(Id=dist_id, IfMatch=etag), "NoSuchDistribution")


def _delete_alb(elbv2, arn):
    _gone_ok(lambda: elbv2.delete_load_balancer(LoadBalancerArn=arn), "LoadBalancerNotFound")
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _delete_group(ec2, group_id):
    """Delete the security group; the deleted load balancer's interfaces can hold it a while."""
    pause = 2.0
    for _ in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    ec2.delete_security_group(GroupId=group_id)


def _origin_behind_cloudfront(ctx, label):
    """An ALB that admits only CloudFront and always refuses, fronted by a new distribution."""
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    cf = ctx.client("cloudfront", region=CF_REGION)
    net = ctx.network()
    assert len(net.subnet_ids) >= 2, f"the network offers {len(net.subnet_ids)} subnet(s), need 2"
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:32].rstrip("-")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    lists = ec2.describe_managed_prefix_lists(
        Filters=[{"Name": "prefix-list-name", "Values": [ORIGIN_FACING_LIST]}]
    )["PrefixLists"]
    assert len(lists) == 1, f"expected one {ORIGIN_FACING_LIST} prefix list, found {len(lists)}"

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real origin reachable only from CloudFront",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _delete_group(ec2, g))
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "PrefixListIds": [{"PrefixListId": lists[0]["PrefixListId"]}],
    }])

    lb = elbv2.create_load_balancer(
        Name=name, Subnets=net.subnet_ids[:2], SecurityGroups=[group_id],
        Scheme="internet-facing", Type="application", IpAddressType="ipv4", Tags=tag,
    )["LoadBalancers"][0]
    ctx.on_cleanup(lambda a=lb["LoadBalancerArn"]: _delete_alb(elbv2, a))
    elbv2.create_listener(
        LoadBalancerArn=lb["LoadBalancerArn"], Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "403", "ContentType": "text/plain", "MessageBody": ORIGIN_BODY,
        }}],
    )

    all_methods = ["GET", "HEAD", "OPTIONS", "PUT", "PATCH", "POST", "DELETE"]
    config = {
        "CallerReference": name,
        "Comment": f"{name} origin conformance",
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": ORIGIN_ID, "DomainName": lb["DNSName"],
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "http-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": ORIGIN_ID,
            "ViewerProtocolPolicy": "allow-all",
            "CachePolicyId": CACHING_DISABLED,
            "AllowedMethods": {
                "Quantity": len(all_methods), "Items": all_methods,
                "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]},
            },
        },
        "CustomErrorResponses": {"Quantity": 1, "Items": [
            {"ErrorCode": 403, "ErrorCachingMinTTL": 0},
        ]},
    }
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": config,
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    ctx.on_cleanup(lambda d=dist["Id"]: _retire_distribution(ctx, cf, d))

    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb["LoadBalancerArn"]], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    return dist["DomainName"], ctx.endpoint_host(dist["DomainName"], 80)


def _get(domain, version=b"HTTP/1.1"):
    """A GET whose request line ends with ``version``; anything after the version is malformed."""
    return (b"GET /conformance-probe " + version + b"\r\nHost: " + domain.encode()
            + b"\r\nConnection: close\r\n\r\n")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A request line carrying a token after its HTTP version is refused at the edge with a 400
    that the ALB origin never produced, while the same request line without it reaches the origin.
    """
    domain, addr = _origin_behind_cloudfront(ctx, "cfmal")

    # Positive control: a well-formed request travels through the edge to the listener's answer.
    status, _, body = _backoff_until(
        ctx, lambda: _http(addr, _get(domain)),
        lambda r: r[0] == 403 and ORIGIN_BODY in r[2],
        "the distribution to relay the origin's fixed refusal",
    )
    assert (status, ORIGIN_BODY in body) == (403, True), (
        f"the well-formed request must reach the origin, got {status!r} {body[:200]!r}"
    )

    bad_status, bad_headers, bad_body = _http(addr, _get(domain, b"HTTP/1.1 surplus"))
    assert bad_status == 400, (
        f"a request line with a token after its version must be refused with 400, got {bad_status!r} "
        f"headers={bad_headers!r} body={bad_body[:300]!r}"
    )
    assert ORIGIN_BODY not in bad_body, (
        f"the malformed request reached the origin: its fixed body came back {bad_body[:300]!r}"
    )
    assert bad_headers.get("server") == "CloudFront", (
        f"the 400 must come from the edge, got server header {bad_headers.get('server')!r}"
    )

    # The identical request minus the surplus token is still served by the origin afterwards.
    again_status, _, again_body = _http(addr, _get(domain))
    assert (again_status, ORIGIN_BODY in again_body) == (403, True), (
        f"the well-formed twin must still reach the origin, got {again_status!r} {again_body[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
