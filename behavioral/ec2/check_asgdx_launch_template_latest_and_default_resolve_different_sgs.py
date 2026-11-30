"""asgdx-launch-template-latest-and-default-resolve-different-sgs."""

from __future__ import annotations

import base64
import time

from behavioral_harness import tags

CHECK = "asgdx-launch-template-latest-and-default-resolve-different-sgs"
GROUP = "resource-binding"
SERVICES = ['ec2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After a second version overrides `SecurityGroupIds`, `$Latest` resolves to the new SG list
    (replaced, not merged) and `$Default` still to the first, with LatestVersionNumber 2 and
    DefaultVersionNumber 1; InstanceType inherits unchanged onto the new version."""
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-asgdx-ltv-")
    vpc = _vpc(ctx, tok)
    sg1 = _bare_sg(ctx, vpc, f"{tok}-a")
    sg2 = _bare_sg(ctx, vpc, f"{tok}-b")
    lt = _launch_template(ctx, tok, sg1)
    v2 = ec2.create_launch_template_version(LaunchTemplateId=lt, SourceVersion="1",
                                            LaunchTemplateData={"SecurityGroupIds": [sg2]})
    assert v2["LaunchTemplateVersion"]["VersionNumber"] == 2, f"second version numbered {v2['LaunchTemplateVersion']['VersionNumber']!r}"
    meta = ec2.describe_launch_templates(LaunchTemplateIds=[lt])["LaunchTemplates"][0]
    nums = (meta["LatestVersionNumber"], meta["DefaultVersionNumber"])
    assert nums == (2, 1), f"(LatestVersionNumber, DefaultVersionNumber) is {nums!r}, expected (2, 1)"

    def sgs(selector: str) -> list:
        v = ec2.describe_launch_template_versions(LaunchTemplateId=lt, Versions=[selector])["LaunchTemplateVersions"]
        assert len(v) == 1, f"{selector} resolved to {len(v)} versions"
        return [v[0]["VersionNumber"], v[0]["LaunchTemplateData"].get("SecurityGroupIds")]

    assert sgs("$Latest") == [2, [sg2]], f"$Latest resolved to {sgs('$Latest')!r}, expected [2, [{sg2!r}]]"
    assert sgs("$Default") == [1, [sg1]], f"$Default resolved to {sgs('$Default')!r}, expected [1, [{sg1!r}]]"
    inherited = ec2.describe_launch_template_versions(LaunchTemplateId=lt, Versions=["2"])[
        "LaunchTemplateVersions"][0]["LaunchTemplateData"]
    assert inherited.get("InstanceType") == "t3.micro", (
        f"version 2 (SourceVersion=1) should inherit InstanceType, got {inherited.get('InstanceType')!r}"
    )


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(fn, what: str, *, retry_codes=(), gone_codes=(), timeout_s=600.0) -> None:
    """Run one delete in an on_cleanup slot: retry the named transient refusals (a dependency still
    draining) within a bounded deadline, treat a not-found as done, and raise everything else."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code in retry_codes and time.monotonic() < deadline:
                time.sleep(10)
                continue
            raise RuntimeError(f"{what}: {code}: {exc}") from exc


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name}]}]


def _vpc(ctx, tok: str) -> str:
    """A bare VPC to scope the resource to; nothing here needs a subnet."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="172.25.0.0/16", TagSpecifications=_tag_spec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidVpcID.NotFound",)))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          timeout_s=60.0, interval_s=2.0, description=f"vpc {vpc} available")
    return vpc


def _bare_sg(ctx, vpc: str, name: str) -> str:
    """A security group created with NO ingress rule: the scenario's fault, constructed."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=name, Description="sim2real asg diagnosis helper sg",
                                   VpcId=vpc, TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidGroup.NotFound",)))
    return sg


def _ami(ctx) -> str:
    name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    return ctx.client("ssm").get_parameter(Name=name)["Parameter"]["Value"]


def _launch_template(ctx, name: str, sg: str, *, user_data: str | None = None) -> str:
    ec2 = ctx.client("ec2")
    data = {"ImageId": _ami(ctx), "InstanceType": "t3.micro", "SecurityGroupIds": [sg],
            "MetadataOptions": {"HttpTokens": "required"}}
    if user_data is not None:
        data["UserData"] = base64.b64encode(user_data.encode()).decode()
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data)
    lt_id = lt["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     f"launch template {lt_id}",
                                     gone_codes=("InvalidLaunchTemplateId.NotFound",)))
    return lt_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
