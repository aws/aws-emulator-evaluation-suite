"""asghc-launch-template-round-trips-imdsv2-user-data-and-its-omissions."""

from __future__ import annotations

import base64
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-launch-template-round-trips-imdsv2-user-data-and-its-omissions"
GROUP = "representation"
SERVICES = ["ec2"]

#: Teardown waits on dependents releasing: instance ENIs after termination, the NLB's ENI after
#: its delete (measured: 26 s), a target group still referenced by a listener.
_TEARDOWN_DEADLINE_S = 600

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


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """The launch template round-trips type, SG, IMDSv2 options and its user data byte-for-byte, and
    keys the template never set (a key pair, an instance profile) stay absent."""
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-asghc-")
    net = _network(ctx, tok)
    sg = _cluster_sg(ctx, tok, net["vpc"])
    lt = _launch_template(ctx, tok, sg)

    rows = ec2.describe_launch_template_versions(LaunchTemplateId=lt["id"],
                                                 Versions=["$Latest"])["LaunchTemplateVersions"]
    assert [(r["VersionNumber"], r["DefaultVersion"]) for r in rows] == [(1, True)], (
        f"a fresh template is version 1 and default: {rows!r}")
    data = rows[0]["LaunchTemplateData"]
    got = {k: data.get(k) for k in ("ImageId", "InstanceType", "SecurityGroupIds",
                                    "MetadataOptions")}
    want = {k: lt["data"][k] for k in got}
    assert got == want, f"declared values did not round-trip: got {got!r}, want {want!r}"
    assert base64.b64decode(data["UserData"]).decode() == _USER_DATA, (
        "the user data did not decode back to the health responder script")
    absent = sorted(k for k in ("KeyName", "IamInstanceProfile", "NetworkInterfaces",
                                "InstanceMarketOptions") if k in data)
    assert absent == [], f"keys the template never set came back: {absent!r}"
    specs = sorted(s["ResourceType"] for s in data["TagSpecifications"])
    assert specs == ["instance", "volume"], f"launch-time tag specs: {specs!r}"
    tmpl = ec2.describe_launch_templates(LaunchTemplateIds=[lt["id"]])["LaunchTemplates"][0]
    assert (tmpl["LaunchTemplateName"], tmpl["DefaultVersionNumber"],
            tmpl["LatestVersionNumber"]) == (tok, 1, 1), f"template header: {tmpl!r}"


# ===== helpers =====
def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call: an EC2 resource's only cleanup handle is its tag."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ENI, a terminating instance).

    A failure raises, so the runner records it in cleanup_detail. A NotFound is success — the
    resource is already gone.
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
    """The stack's launch template: t3.micro, AL2023, the cluster SG, IMDSv2 required (hop 2),
    and the user data that serves 200 on :4000/health-check. Instances and volumes are tagged at
    launch so cleanup can find them."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
