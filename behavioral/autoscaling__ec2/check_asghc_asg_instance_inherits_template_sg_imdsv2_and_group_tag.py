"""asghc-asg-instance-inherits-template-sg-imdsv2-and-group-tag."""

from __future__ import annotations

import base64
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-asg-instance-inherits-template-sg-imdsv2-and-group-tag"
GROUP = "launch"
SERVICES = ["autoscaling", "ec2"]

#: Teardown waits on dependents releasing: instance ENIs after termination, the NLB's ENI after
#: its delete (about 26 s), a target group still referenced by a listener.
_TEARDOWN_DEADLINE_S = 600

#: SetDesiredCapacity to an InService t3.micro is typically 10-30 s; generous headroom.
_LAUNCH_DEADLINE_S = 420

_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"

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


@tags("axis:happy-path", "concern:data-plane", "plane:data", "dp:api", "cap:c4")
def run(ctx) -> None:
    """Scaling the group to 1 launches an instance carrying the $Latest template's security group,
    type, AMI and IMDSv2 options, in the group's subnet, tagged with the group and template ids.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-asghc-")
    net = _network(ctx, tok)
    sg = _cluster_sg(ctx, tok, net["vpc"])
    lt = _launch_template(ctx, tok, sg)
    name = _asg(ctx, tok, lt, net["subnet"], hc_type="EC2")

    # EC2 health checks and no target group, so nothing replaces the instance mid-assertion.
    g = _group(ctx, name)
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=1,
                                  MaxSize=max(g["MaxSize"], 1), DesiredCapacity=1)
    ids = _in_service(ctx, name)
    assert len(ids) == 1, f"desired 1 produced {len(ids)} InService instances: {ids!r}"
    inst = ec2.describe_instances(InstanceIds=ids)["Reservations"][0]["Instances"][0]

    got = {"type": inst["InstanceType"], "ami": inst["ImageId"], "subnet": inst["SubnetId"],
           "sgs": sorted(s["GroupId"] for s in inst["SecurityGroups"])}
    want = {"type": "t3.micro", "ami": lt["data"]["ImageId"], "subnet": net["subnet"],
            "sgs": [sg]}
    assert got == want, f"the instance did not inherit the template: got {got!r}, want {want!r}"
    md = {k: inst["MetadataOptions"].get(k)
          for k in ("HttpTokens", "HttpPutResponseHopLimit", "HttpEndpoint")}
    assert md == {"HttpTokens": "required", "HttpPutResponseHopLimit": 2,
                  "HttpEndpoint": "enabled"}, f"IMDS options did not propagate: {md!r}"
    tagmap = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
    assert tagmap.get("aws:autoscaling:groupName") == name, (
        f"the instance is not tagged with its group: {tagmap!r}")
    assert tagmap.get("sim2real") == "asghc", f"the group's PropagateAtLaunch tag is missing: {tagmap!r}"
    assert tagmap.get("aws:ec2launchtemplate:id") == lt["id"], (
        f"the instance does not name its launch template: {tagmap!r}")
    assert _live_instances(ctx, name) == ids, (
        "EC2's tag-filtered view of the group's live instances disagrees with the group's own")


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
    """Tag at create, in the same call: an EC2 resource's only cleanup handle is its tag."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ENI, a terminating instance).

    A failure raises; a NotFound is success (the resource is already gone).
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
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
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
    """The stack's instance security group: self-referencing rules only.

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
    """The stack's launch template: t3.micro, AL2023, the cluster SG, IMDSv2 required (hop 2),
    and the user data that serves 200 on :4000/health-check. Instances and volumes are tagged at
    launch so a leftover can be found by tag."""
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
    still reports live under the group's tag. A timeout raises."""
    asg = ctx.client("autoscaling")
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return  # never created (a refused create) or already deleted
    _retry_teardown(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0), f"asg {name} scale-in",
        codes=("ScalingActivityInProgress",), timeout_s=60)
    _retry_teardown(lambda: asg.delete_auto_scaling_group(AutoScalingGroupName=name,
                                                          ForceDelete=True),
                    f"asg {name}", codes=("ScalingActivityInProgress", "ResourceInUse"))
    try:
        _poll(lambda: (asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])
                       ["AutoScalingGroups"], _live_instances(ctx, name)),
              lambda r: not r[0] and not r[1], timeout_s=_TEARDOWN_DEADLINE_S, interval_s=10.0,
              description=f"asg {name} and its instances gone")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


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


def _in_service(ctx, name: str, n: int = 1) -> list[str]:
    """Poll the group to n InService instances; returns their ids."""
    g = _poll(lambda: _group(ctx, name),
              lambda g: len([i for i in g["Instances"] if i["LifecycleState"] == "InService"]) >= n,
              timeout_s=_LAUNCH_DEADLINE_S, interval_s=5.0,
              description=f"asg {name} has {n} InService instance(s)")
    return sorted(i["InstanceId"] for i in g["Instances"] if i["LifecycleState"] == "InService")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
