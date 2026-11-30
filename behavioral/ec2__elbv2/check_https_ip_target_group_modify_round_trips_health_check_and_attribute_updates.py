"""https-ip-target-group-modify-round-trips-health-check-and-attribute-updates."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "https-ip-target-group-modify-round-trips-health-check-and-attribute-updates"
GROUP = "config-round-trip"
SERVICES = ["ec2", "elbv2"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyTargetGroup on an HTTPS IP target group changes only the health-check fields named in
    the request, leaving its protocol, port, VPC and type binding fixed; ModifyTargetGroupAttributes
    changes only the attribute it names, leaving the group's other documented defaults untouched.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_ModifyTargetGroup.html
    """
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-nb-")
    vpc = _vpc(ctx, tok)
    tg = _ip_group(ctx, tok, vpc)

    created = elb.describe_target_groups(TargetGroupArns=[tg])["TargetGroups"][0]
    fixed = {k: created.get(k) for k in ("Protocol", "Port", "VpcId", "TargetType", "ProtocolVersion")}
    want_fixed = {"Protocol": "HTTPS", "Port": 443, "VpcId": vpc, "TargetType": "ip",
                  "ProtocolVersion": "HTTP1"}
    assert fixed == want_fixed, f"the created group reads {fixed!r}, expected {want_fixed!r}"

    elb.modify_target_group(
        TargetGroupArn=tg, HealthCheckPath="/healthz", HealthCheckPort="8443",
        HealthCheckIntervalSeconds=15, HealthCheckTimeoutSeconds=8,
        HealthyThresholdCount=3, UnhealthyThresholdCount=4, Matcher={"HttpCode": "200-299"})
    updated = elb.describe_target_groups(TargetGroupArns=[tg])["TargetGroups"][0]
    changed = {k: updated.get(k) for k in (
        "HealthCheckPath", "HealthCheckPort", "HealthCheckIntervalSeconds",
        "HealthCheckTimeoutSeconds", "HealthyThresholdCount", "UnhealthyThresholdCount", "Matcher")}
    want_changed = {"HealthCheckPath": "/healthz", "HealthCheckPort": "8443",
                    "HealthCheckIntervalSeconds": 15, "HealthCheckTimeoutSeconds": 8,
                    "HealthyThresholdCount": 3, "UnhealthyThresholdCount": 4,
                    "Matcher": {"HttpCode": "200-299"}}
    assert changed == want_changed, (
        f"after ModifyTargetGroup the health check reads {changed!r}, expected {want_changed!r}"
    )
    still_fixed = {k: updated.get(k) for k in want_fixed}
    assert still_fixed == want_fixed, (
        f"ModifyTargetGroup moved a field it was never given: {still_fixed!r}, was {want_fixed!r}"
    )

    before_attrs = {a["Key"]: a["Value"] for a in elb.describe_target_group_attributes(
        TargetGroupArn=tg)["Attributes"]}
    assert before_attrs.get("deregistration_delay.timeout_seconds") == "300", (
        f"the default deregistration delay is 300 s, got "
        f"{before_attrs.get('deregistration_delay.timeout_seconds')!r}"
    )
    elb.modify_target_group_attributes(
        TargetGroupArn=tg, Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": "60"}])
    after_attrs = {a["Key"]: a["Value"] for a in elb.describe_target_group_attributes(
        TargetGroupArn=tg)["Attributes"]}
    assert after_attrs.get("deregistration_delay.timeout_seconds") == "60", (
        f"ModifyTargetGroupAttributes should have set the delay to 60 s, got "
        f"{after_attrs.get('deregistration_delay.timeout_seconds')!r}"
    )
    other_before = {k: v for k, v in before_attrs.items() if k != "deregistration_delay.timeout_seconds"}
    other_after = {k: v for k, v in after_attrs.items() if k != "deregistration_delay.timeout_seconds"}
    assert other_after == other_before, (
        f"modifying only the deregistration delay changed other attributes: before {other_before!r}, "
        f"after {other_after!r}"
    )


# ===== helpers =====
def _teardown(undo, *not_found: str):
    """``undo()``, where only one of ``not_found``'s codes means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _vpc(ctx, tok: str) -> str:
    """A fresh VPC: an IP target group only needs a VPC binding, no subnets or load balancer."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.90.0.0/16", TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    return vpc


def _ip_group(ctx, name: str, vpc: str) -> str:
    """An HTTPS:443 IP-type target group with an HTTPS health check on /."""
    elb = ctx.client("elbv2")
    tg = elb.create_target_group(
        Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip", HealthCheckEnabled=True,
        HealthCheckProtocol="HTTPS", HealthCheckPort="443", HealthCheckPath="/",
        HealthyThresholdCount=2, UnhealthyThresholdCount=5, Matcher={"HttpCode": "200,302"},
        Tags=[{"Key": "sim2real", "Value": CHECK}])["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn), "TargetGroupNotFound"))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
