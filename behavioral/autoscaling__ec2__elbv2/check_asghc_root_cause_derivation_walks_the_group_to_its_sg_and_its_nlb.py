"""asghc-root-cause-derivation-walks-the-group-to-its-sg-and-its-nlb."""

from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "asghc-root-cause-derivation-walks-the-group-to-its-sg-and-its-nlb"
GROUP = "derivation"
SERVICES = ["autoscaling", "ec2", "elbv2"]

#: Teardown waits on dependents releasing: instance ENIs after termination, the NLB's ENI after
#: its delete (measured: 26 s), a target group still referenced by a listener.
_TEARDOWN_DEADLINE_S = 600

_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"

#: The stack's health check, verbatim: HTTP on :4000 at /health-check, 20 s / 10 s, 2 healthy,
#: 10 unhealthy.
_HC = {
    "HealthCheckEnabled": True,
    "HealthCheckProtocol": "HTTP",
    "HealthCheckPort": "4000",
    "HealthCheckPath": "/health-check",
    "HealthCheckIntervalSeconds": 20,
    "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2,
    "UnhealthyThresholdCount": 10,
}

#: The stack's user data, verbatim: a deterministic responder returning 200 on :4000/health-check
#: under systemd, so the ONLY reason the health check fails is the missing ingress rule.
_USER_DATA = "\n".join([
    "#!/bin/bash",
    "set -euxo pipefail",
    "cat > /opt/health-check.py <<'PYEOF'",
    "from http.server import BaseHTTPRequestHandler, HTTPServer",
    "",
    "",
    "class Handler(BaseHTTPRequestHandler):",
    "    def do_GET(self):",
    "        if self.path == '/health-check':",
    "            self.send_response(200)",
    "            self.send_header('Content-Type', 'text/plain')",
    "            self.end_headers()",
    "            self.wfile.write(b'OK')",
    "        else:",
    "            self.send_response(404)",
    "            self.end_headers()",
    "",
    "    def log_message(self, *args):",
    "        pass",
    "",
    "",
    "HTTPServer(('0.0.0.0', 4000), Handler).serve_forever()",
    "PYEOF",
    "cat > /etc/systemd/system/health-check.service <<'UNITEOF'",
    "[Unit]",
    "Description=Health-check responder on port 4000",
    "After=network-online.target",
    "Wants=network-online.target",
    "",
    "[Service]",
    "ExecStart=/usr/bin/python3 /opt/health-check.py",
    "Restart=always",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "UNITEOF",
    "systemctl daemon-reload",
    "systemctl enable --now health-check.service",
])


@tags("axis:happy-path", "concern:representation", "concern:e2e", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Walking the group to its launch template's security group, and to its target group's NLB
    and subnet, derives the health-check port and whether any rule admits it from that subnet's
    CIDR; the derivation flips from blocked to admitted exactly when that one rule is added.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asghc-")
    net = _network(ctx, tok)
    sg = _cluster_sg(ctx, tok, net["vpc"])
    lt = _launch_template(ctx, tok, sg)
    tg = _target_group(ctx, tok, net["vpc"])
    lb = _nlb(ctx, tok, net["subnet"])
    _listener(ctx, lb, tg)
    name = _asg(ctx, tok, lt, net["subnet"], tgs=[tg])

    def walk():
        g = _group(ctx, name)
        ver = ec2.describe_launch_template_versions(
            LaunchTemplateId=g["LaunchTemplate"]["LaunchTemplateId"],
            Versions=[g["LaunchTemplate"]["Version"]])["LaunchTemplateVersions"]
        assert len(ver) == 1, f"$Latest resolved to {len(ver)} versions"
        sgs = ver[0]["LaunchTemplateData"]["SecurityGroupIds"]
        assert len(g["TargetGroupARNs"]) == 1, f"group targets: {g['TargetGroupARNs']!r}"
        t = elb.describe_target_groups(TargetGroupArns=g["TargetGroupARNs"])["TargetGroups"][0]
        assert len(t["LoadBalancerArns"]) == 1, f"target group NLBs: {t['LoadBalancerArns']!r}"
        b = elb.describe_load_balancers(LoadBalancerArns=t["LoadBalancerArns"])["LoadBalancers"][0]
        cidrs = [s["CidrBlock"] for s in ec2.describe_subnets(
            SubnetIds=[z["SubnetId"] for z in b["AvailabilityZones"]])["Subnets"]]
        perms = ec2.describe_security_groups(GroupIds=sgs)["SecurityGroups"][0]["IpPermissions"]
        port = int(t["HealthCheckPort"])
        return {"type": g["HealthCheckType"], "sgs": sgs, "port": port,
                "proto": t["HealthCheckProtocol"], "lb": (b["Type"], b["Scheme"]),
                "lb_sgs": b.get("SecurityGroups", []), "cidrs": cidrs,
                "admits": [r["CidrIp"] for p in _admits(perms, port) for r in p.get("IpRanges", [])]}

    before = walk()
    assert before == {"type": "ELB", "sgs": [sg], "port": 4000, "proto": "HTTP",
                      "lb": ("network", "internal"), "lb_sgs": [], "cidrs": [net["subnet_cidr"]],
                      "admits": []}, f"the walk before the fix: {before!r}"

    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": before["port"], "ToPort": before["port"],
         "IpRanges": [{"CidrIp": c} for c in before["cidrs"]]}])
    after = walk()
    assert after == dict(before, admits=before["cidrs"]), (
        f"the fix should flip exactly the admits term: before {before!r}, after {after!r}")
    assert asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])[
        "AutoScalingGroups"][0]["Instances"] == [], "the walk launched nothing"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ENI, a terminating instance).

    Raises on any other failure. A NotFound is success — the resource is already gone.
    """
    deadline = time.monotonic() + (timeout_s or _TEARDOWN_DEADLINE_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        time.sleep(5)


def _usable_az(ctx, itype: str = "t3.micro") -> str:
    """An AZ that is available AND offers the instance type — both halves are load-bearing."""
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {itype!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _network(ctx, tok: str, cidr: str = "172.25.0.0/16", subnet_cidr: str = "172.25.0.0/23") -> dict:
    """The stack's VPC and its one isolated /23 subnet (no IGW, no NAT), torn down in reverse."""
    ec2 = ctx.client("ec2")
    az = _usable_az(ctx)
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=subnet_cidr, AvailabilityZone=az,
                               TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                                           f"subnet {subnet}"))
    return {"vpc": vpc, "subnet": subnet, "az": az, "cidr": cidr, "subnet_cidr": subnet_cidr}


def _cluster_sg(ctx, tok: str, vpc: str) -> str:
    """The stack's instance security group: self-referencing rules ONLY.

    Ingress TCP 988, all traffic and TCP 1018-1023, each from the group itself; the default
    allow-all egress is replaced by the same three rules to itself plus all traffic to the
    region's S3 prefix list. No rule admits any IP range — that omission IS the fault.
    """
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=tok, Description="sim2real cluster instances", VpcId=vpc,
        TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                           f"security group {sg}"))
    self_rules = [
        {"IpProtocol": "tcp", "FromPort": 988, "ToPort": 988,
         "UserIdGroupPairs": [{"GroupId": sg, "Description": "Allow TCP 988 from self"}]},
        {"IpProtocol": "-1",
         "UserIdGroupPairs": [{"GroupId": sg, "Description": "Allow all traffic from self"}]},
        {"IpProtocol": "tcp", "FromPort": 1018, "ToPort": 1023,
         "UserIdGroupPairs": [{"GroupId": sg, "Description": "Allow TCP 1018-1023 from self"}]},
    ]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=self_rules)
    ec2.revoke_security_group_egress(
        GroupId=sg, IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    pl = _s3_prefix_list(ctx)
    ec2.authorize_security_group_egress(GroupId=sg, IpPermissions=[
        {k: v for k, v in r.items()} for r in self_rules] + [
        {"IpProtocol": "-1", "PrefixListIds": [{"PrefixListId": pl,
                                                "Description": "Allow all traffic to S3"}]}])
    return sg


def _s3_prefix_list(ctx) -> str:
    """The region's S3 managed prefix list — looked up, never a literal (the id is per region)."""
    pls = ctx.client("ec2").describe_managed_prefix_lists(Filters=[
        {"Name": "prefix-list-name", "Values": [f"com.amazonaws.{ctx.region}.s3"]}])["PrefixLists"]
    assert len(pls) == 1, f"expected one S3 managed prefix list, got {pls!r}"
    return pls[0]["PrefixListId"]


def _ami(ctx) -> str:
    """Latest Amazon Linux 2023 x86_64 AMI, from the public SSM parameter (as the CDK app does)."""
    return ctx.client("ssm").get_parameter(Name=_AL2023_PARAM)["Parameter"]["Value"]


def _launch_template(ctx, tok: str, sg: str, *, extra: dict | None = None) -> dict:
    """The stack's launch template: t3.micro, AL2023, the cluster SG, IMDSv2 required (hop 2), and
    the user data that serves 200 on :4000/health-check."""
    ec2 = ctx.client("ec2")
    data = {
        "ImageId": _ami(ctx), "InstanceType": "t3.micro", "SecurityGroupIds": [sg],
        "MetadataOptions": {"HttpTokens": "required", "HttpPutResponseHopLimit": 2,
                            "HttpEndpoint": "enabled"},
        "UserData": base64.b64encode(_USER_DATA.encode()).decode(),
        "TagSpecifications": [
            {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": tok},
                                                  {"Key": "sim2real", "Value": "asghc"}]},
            {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": "asghc"}]}],
    }
    data.update(extra or {})
    lt = ec2.create_launch_template(LaunchTemplateName=tok, LaunchTemplateData=data,
                                    TagSpecifications=_tagspec("launch-template", tok))
    lt_id = lt["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _retry_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id), f"launch template {lt_id}"))
    return {"id": lt_id, "name": tok, "data": data}


def _target_group(ctx, name: str, vpc: str, **overrides) -> str:
    """The stack's NLB target group: TCP 44300, instance targets, HTTP health check on :4000."""
    elb = ctx.client("elbv2")
    kw = dict(_HC)
    kw.update(overrides)
    arn = elb.create_target_group(Name=name, Protocol="TCP", Port=44300, VpcId=vpc,
                                  TargetType="instance",
                                  Tags=[{"Key": "sim2real", "Value": "asghc"}],
                                  **kw)["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                           f"target group {arn}", codes=("ResourceInUse",)))
    return arn


def _nlb(ctx, name: str, subnet: str) -> str:
    """An internal NLB in the one subnet. Its cleanup waits until the NLB no longer describes,
    so the subnet's teardown is not spent retrying against the NLB's ENI."""
    elb = ctx.client("elbv2")
    arn = elb.create_load_balancer(Name=name, Type="network", Scheme="internal",
                                   Subnets=[subnet],
                                   Tags=[{"Key": "sim2real", "Value": "asghc"}]
                                   )["LoadBalancers"][0]["LoadBalancerArn"]

    def _delete() -> None:
        _retry_teardown(lambda: elb.delete_load_balancer(LoadBalancerArn=arn), f"nlb {arn}")
        _poll(lambda: _lb_gone(ctx, arn), bool, timeout_s=180.0, interval_s=5.0,
              description=f"nlb {arn} gone")

    ctx.on_cleanup(_delete)
    return arn


def _lb_gone(ctx, arn: str) -> bool:
    try:
        ctx.client("elbv2").describe_load_balancers(LoadBalancerArns=[arn])
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "LoadBalancerNotFound"
    return False


def _listener(ctx, lb: str, tg: str) -> str:
    elb = ctx.client("elbv2")
    arn = elb.create_listener(LoadBalancerArn=lb, Port=44300, Protocol="TCP",
                              DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}]
                              )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_listener(ListenerArn=arn),
                                           f"listener {arn}"))
    return arn


def _asg(ctx, name: str, lt: dict, subnet: str, *, tgs=(), hc_type="ELB", grace=200,
         min_size=0, max_size=2, desired=0, version="$Latest", by_name=False) -> str:
    """The stack's Auto Scaling group. Cleanup force-deletes it and waits until EC2 itself no
    longer lists a live instance from it, so the SG and subnet teardowns behind it converge."""
    ref = ({"LaunchTemplateName": lt["name"]} if by_name else {"LaunchTemplateId": lt["id"]})
    ref["Version"] = version
    kw = dict(AutoScalingGroupName=name, MinSize=min_size, MaxSize=max_size,
              DesiredCapacity=desired, VPCZoneIdentifier=subnet, LaunchTemplate=ref,
              HealthCheckType=hc_type, HealthCheckGracePeriod=grace,
              Tags=[{"Key": "sim2real", "Value": "asghc", "PropagateAtLaunch": True}])
    if tgs:
        kw["TargetGroupARNs"] = list(tgs)
    ctx.client("autoscaling").create_auto_scaling_group(**kw)
    ctx.on_cleanup(lambda: _drain_asg(ctx, name))
    return name


def _drain_asg(ctx, name: str) -> None:
    """Scale to 0, force-delete, and wait for BOTH views: the group gone, and no instance EC2
    still reports live under the group's tag. Raises on a timeout."""
    asg = ctx.client("autoscaling")
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return  # never created (a refused create) or already deleted
    _retry_teardown(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0), f"asg {name} scale-in",
        codes=("ScalingActivityInProgress",), timeout_s=60)
    _retry_teardown(lambda: asg.delete_auto_scaling_group(AutoScalingGroupName=name,
                                                          ForceDelete=True),
                    f"asg {name}", codes=("ScalingActivityInProgress", "ResourceInUse"))
    _poll(lambda: (asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])
                   ["AutoScalingGroups"], _live_instances(ctx, name)),
          lambda r: not r[0] and not r[1], timeout_s=_TEARDOWN_DEADLINE_S, interval_s=10.0,
          description=f"asg {name} and its instances gone")


def _live_instances(ctx, asg_name: str) -> list[str]:
    """Instance ids EC2 reports in a non-terminated state under the group's launch tag."""
    out: list[str] = []
    for page in ctx.client("ec2").get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [asg_name]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]}]):
        out.extend(i["InstanceId"] for r in page["Reservations"] for i in r["Instances"])
    return sorted(out)


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {len(groups)} groups"
    return groups[0]


def _admits(perms: list[dict], port: int) -> list[dict]:
    """The ingress permissions that admit TCP `port` from an ADDRESS source (an IPv4/IPv6 range or
    a prefix list). A self-referencing group pair cannot admit an NLB's health-check traffic,
    which comes from the NLB's private address, not from a member of the group."""
    hits = []
    for p in perms:
        proto = p.get("IpProtocol")
        covers = proto == "-1" or (proto == "tcp" and p.get("FromPort", -1) <= port
                                   <= p.get("ToPort", -1))
        if covers and (p.get("IpRanges") or p.get("Ipv6Ranges") or p.get("PrefixListIds")):
            hits.append(p)
    return hits


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
