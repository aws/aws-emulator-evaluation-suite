"""failover-primary-alias-to-classic-load-balancer-without-target-health-rejected."""

from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failover-primary-alias-to-classic-load-balancer-without-target-health-rejected"
GROUP = "alias-health"
SERVICES = ["elb", "route53"]

_TAG = {"Key": "sim2real", "Value": "clb-failover-alias"}
_SECONDARY_IP = "198.51.100.61"


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_zone(r53, zone_id):
    try:
        pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        added = [r for p in pages for r in p["ResourceRecordSets"] if r["Type"] not in ("NS", "SOA")]
        if added:
            r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
                {"Action": "DELETE", "ResourceRecordSet": r} for r in added]})
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


def _interfaces(ec2, lb_name):
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "description", "Values": [f"ELB {lb_name}"]}])
    return [i["NetworkInterfaceId"] for p in pages for i in p["NetworkInterfaces"]]


def _drop_balancer(elb, ec2, name):
    elb.delete_load_balancer(LoadBalancerName=name)  # a name already gone also succeeds
    deadline = time.monotonic() + 240
    while _interfaces(ec2, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"the interfaces of {name} were not released within 240s")
        time.sleep(2)


def _named(r53, zone_id, name):
    pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
    return sorted((r["SetIdentifier"], r.get("Failover"))
                  for p in pages for r in p["ResourceRecordSets"] if r["Name"] == name)


def _pair(name, target, evaluate):
    return [
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": name, "Type": "A", "SetIdentifier": "primary", "Failover": "PRIMARY",
            "AliasTarget": {**target, "EvaluateTargetHealth": evaluate}}},
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": name, "Type": "A", "SetIdentifier": "secondary", "Failover": "SECONDARY",
            "TTL": 60, "ResourceRecords": [{"Value": _SECONDARY_IP}]}},
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A failover PRIMARY alias to a Classic Load Balancer with EvaluateTargetHealth false and no
    health check is refused, since its SECONDARY could never be served; with it true it is accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-failover-configuring.html
    """
    r53, elb, ec2 = ctx.client("route53"), ctx.client("elb"), ctx.client("ec2")
    net = ctx.network()

    zone_name = f"{ctx.unique_name('sim2real-clbfo-')}.example.test"
    zone_id = r53.create_hosted_zone(Name=zone_name, CallerReference=secrets.token_hex(16),
                                     HostedZoneConfig={"Comment": "sim2real check zone"},
                                     )["HostedZone"]["Id"]
    ctx.on_cleanup(lambda: _drop_zone(r53, zone_id))
    assert re.fullmatch(r"/hostedzone/Z[A-Z0-9]+", zone_id), f"unexpected zone id shape {zone_id!r}"

    lb_name = ctx.unique_name("sim2real-clbfo-")
    elb.create_load_balancer(
        LoadBalancerName=lb_name, Scheme="internal", Subnets=net.subnet_ids[:2],
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 80, "InstanceProtocol": "TCP",
                    "InstancePort": 80}],
        Tags=[_TAG])
    ctx.on_cleanup(lambda: _drop_balancer(elb, ec2, lb_name))
    desc = elb.describe_load_balancers(LoadBalancerNames=[lb_name])["LoadBalancerDescriptions"][0]
    target = {"HostedZoneId": desc["CanonicalHostedZoneNameID"], "DNSName": desc["DNSName"]}

    control = f"control.{zone_name}"
    r53.change_resource_record_sets(HostedZoneId=zone_id,
                                    ChangeBatch={"Changes": _pair(control, target, True)})
    got = _named(r53, zone_id, f"{control}.")
    assert got == [("primary", "PRIMARY"), ("secondary", "SECONDARY")], (
        f"the evaluating failover pair must be stored: {got!r}")

    subject = f"subject.{zone_name}"
    refused = _refusal(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": _pair(subject, target, False)}))
    code, message = refused
    assert code == "InvalidChangeBatch", f"unexpected refusal code {refused!r}"
    # The message names the record between a fixed head and a fixed tail.
    assert message.startswith("[RRSet with DNS name ") and message.endswith(
        ", type A, SetIdentifier primary cannot be a primary without EvaluateTargetHealth set to "
        "true or an associated health check as a secondary would never be returned.]"), (
        f"unexpected refusal message {message!r}")
    got = _named(r53, zone_id, f"{subject}.")
    assert got == [], f"a refused batch must store neither record of the pair: {got!r}"

    r53.change_resource_record_sets(HostedZoneId=zone_id,
                                    ChangeBatch={"Changes": _pair(subject, target, True)})
    got = _named(r53, zone_id, f"{subject}.")
    assert got == [("primary", "PRIMARY"), ("secondary", "SECONDARY")], (
        f"the same pair with EvaluateTargetHealth true must be stored: {got!r}")

    _drop_balancer(elb, ec2, lb_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
