"""internal-alb-and-nlb-publish-bare-regional-dns-names."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "internal-alb-and-nlb-publish-bare-regional-dns-names"
GROUP = "load-balancer-dns"
SERVICES = ["elbv2"]

_TAGS = [{"Key": "sim2real", "Value": "internal-dns-names"}]
_ZONE_ID = re.compile(r"Z[0-9A-Z]{5,32}")


def _deadline(ctx, cap: float, floor: float = 30.0) -> float:
    left = ctx.time_left()
    span = cap if left is None else max(floor, min(cap, left - 30.0))
    return time.monotonic() + span


def _remove_lb(ctx, elb, arn: str) -> None:
    """Delete the load balancer and poll until it reads not found."""
    try:
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = _deadline(ctx, 300.0)
    while True:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("load balancer still listed after its delete")
        time.sleep(2)


def _bare_host(label: str, host: str) -> list[str]:
    """Assert ``host`` is a bare DNS name and return its labels."""
    assert host and host == host.strip(), f"{label} DNSName is empty or padded: {host!r}"
    assert not re.search(r"[:/@?#\s]", host), f"{label} DNSName is not a bare host: {host!r}"
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise AssertionError(f"{label} DNSName is an IP address, not a host name: {host!r}")
    labels = host.split(".")
    assert all(re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", part) for part in labels), (
        f"{label} DNSName has a label that is not a lowercase DNS label: {host!r}"
    )
    return labels


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An internal ALB publishes internal-<name>-<id>.<region>.elb.amazonaws.com and an internal NLB
    <name>-<hex>.elb.<region>.amazonaws.com, bare hosts; every load balancer of one type carries the
    same canonical zone id, and the two types carry different ones.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"the network offers {len(subnets)} subnet(s), need two zones"

    published = {}
    for kind, lb_type, slot in (
        ("app", "application", 0), ("app", "application", 1),
        ("net", "network", 0), ("net", "network", 1),
    ):
        name = ctx.unique_name("sim2real-dn-")
        extra = {"SecurityGroups": [net.security_group_id]} if lb_type == "application" else {}
        lb = elb.create_load_balancer(
            Name=name, Subnets=subnets, Scheme="internal", Type=lb_type, Tags=_TAGS, **extra
        )["LoadBalancers"][0]
        arn = lb["LoadBalancerArn"]
        ctx.on_cleanup(lambda a=arn: _remove_lb(ctx, elb, a), holds_earlier=True)
        assert re.fullmatch(
            rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:loadbalancer/{kind}/{name}/[0-9a-f]{{16}}",
            arn,
        ), f"{lb_type} load balancer ARN has an unexpected shape: {arn!r}"
        assert lb["Scheme"] == "internal", f"{lb_type} scheme read {lb['Scheme']!r}"
        published[(lb_type, slot)] = (name, arn, lb["DNSName"], lb["CanonicalHostedZoneId"])

    alb_name, alb_arn, alb_dns, alb_zone = published[("application", 0)]
    nlb_name, nlb_arn, nlb_dns, nlb_zone = published[("network", 0)]

    alb_labels = _bare_host("ALB", alb_dns)
    nlb_labels = _bare_host("NLB", nlb_dns)
    assert re.fullmatch(rf"internal-{alb_name}-\d+", alb_labels[0]), (
        f"internal ALB DNSName does not start with internal-<name>-<id>: {alb_dns!r}"
    )
    assert re.fullmatch(rf"{nlb_name}-[0-9a-f]+", nlb_labels[0]), (
        f"internal NLB DNSName does not start with <name>-<hex>: {nlb_dns!r}"
    )
    for label, host, path_labels in (
        ("ALB", alb_dns, (ctx.region, "elb", "amazonaws", "com")),
        ("NLB", nlb_dns, ("elb", ctx.region, "amazonaws", "com")),
    ):
        problem = ctx.published_url_mismatch(f"https://{host}", labels=path_labels)
        assert problem is None, f"{label} DNSName {host!r} is not the published host form: {problem}"

    for label, zone in (("ALB", alb_zone), ("NLB", nlb_zone)):
        assert _ZONE_ID.fullmatch(zone), f"{label} CanonicalHostedZoneId has an unexpected shape: {zone!r}"
    # One zone per type: a second load balancer of each type carries its type's zone id.
    for lb_type, zone in (("application", alb_zone), ("network", nlb_zone)):
        other = published[(lb_type, 1)][3]
        assert other == zone, (
            f"two {lb_type} load balancers carry different CanonicalHostedZoneIds {zone!r}, {other!r}"
        )
    assert alb_zone != nlb_zone, (
        f"application and network load balancers share CanonicalHostedZoneId {alb_zone!r}"
    )

    # An independent read returns the same published names and zones.
    for arn, dns, zone, label in ((alb_arn, alb_dns, alb_zone, "ALB"), (nlb_arn, nlb_dns, nlb_zone, "NLB")):
        read = elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"]
        assert len(read) == 1, f"DescribeLoadBalancers returned {len(read)} entries for the {label}"
        assert (read[0]["DNSName"], read[0]["CanonicalHostedZoneId"]) == (dns, zone), (
            f"{label} described as {(read[0]['DNSName'], read[0]['CanonicalHostedZoneId'])!r}, "
            f"created as {(dns, zone)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
