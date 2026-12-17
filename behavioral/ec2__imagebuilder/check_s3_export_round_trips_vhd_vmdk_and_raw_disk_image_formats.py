"""s3-export-round-trips-vhd-vmdk-and-raw-disk-image-formats."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-export-round-trips-vhd-vmdk-and-raw-disk-image-formats"
GROUP = "distribution"
SERVICES = ["ec2", "imagebuilder"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _export_target(ctx, s3, iam, label: str) -> tuple[str, str]:
    """A bucket and a VM Import/Export role allowed to write disk images into it."""
    bucket = ctx.unique_name("sim2real-xsvc-vmdisk-").lower()
    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    role = ctx.unique_name("sim2real-xsvc-vmexport-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "vmie.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": label}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    writes = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:GetObject", "s3:PutObject"],
        "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="disk-export", PolicyDocument=json.dumps(writes))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="disk-export"), "NoSuchEntity"))
    return bucket, role


def _listed(ib, name: str) -> list[str]:
    """Names of distribution configurations called ``name``, across every page."""
    found, token = [], None
    while True:
        page = ib.list_distribution_configurations(
            filters=[{"name": "name", "values": [name]}], **({"nextToken": token} if token else {}))
        found += [s["name"] for s in page["distributionConfigurationSummaryList"]]
        token = page.get("nextToken")
        if not token:
            return found


def _create_config(ctx, ib, name: str, distributions: list, label: str) -> str:
    """Create distribution configuration ``name`` and register its delete."""
    arn = ib.create_distribution_configuration(
        name=name, distributions=distributions, clientToken=ctx.unique_name("tok-"),
        tags={"sim2real": label})["distributionConfigurationArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}"
        rf":distribution-configuration/{re.escape(name.lower())}", arn,
    ), f"distribution configuration ARN has an unexpected form: {arn!r}"
    ctx.on_cleanup(_teardown(
        lambda: ib.delete_distribution_configuration(distributionConfigurationArn=arn),
        "ResourceNotFoundException"))
    return arn


def _launch_template(ctx, ec2, label: str) -> str:
    """A tagged EC2 launch template; its delete is registered."""
    lt = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-lt-"),
        LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    assert re.fullmatch(r"lt-[0-9a-f]{17}", lt), f"launch template id has an unexpected form: {lt!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt),
                             "InvalidLaunchTemplateId.NotFound"))
    return lt


def _stored(ib, arn: str, fmt: str, budget_s: float = 60.0) -> list:
    """The stored distributions once the export format reads back as ``fmt``."""
    deadline = time.monotonic() + budget_s
    while True:
        dists = ib.get_distribution_configuration(
            distributionConfigurationArn=arn)["distributionConfiguration"]["distributions"]
        if dists and dists[0].get("s3ExportConfiguration", {}).get("diskImageFormat") == fmt:
            return dists
        if time.monotonic() > deadline:
            raise AssertionError(f"export format never read back as {fmt!r}; last read {dists!r}")
        time.sleep(2)


def _until_listed(ib, name: str, budget_s: float = 60.0) -> list[str]:
    """The listing for ``name`` once it holds the configuration."""
    deadline = time.monotonic() + budget_s
    while True:
        names = _listed(ib, name)
        if names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"{name!r} never appeared in ListDistributionConfigurations")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An S3 export stores each of the VHD, VMDK and RAW disk image formats as sent, while the
    same distribution keeps the EC2 launch template it names, owned by the caller's account.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/cr-upd-ami-distribution-settings.html
    """
    ib, ec2 = ctx.client("imagebuilder"), ctx.client("ec2")
    bucket, role = _export_target(ctx, ctx.client("s3"), ctx.client("iam"), CHECK)
    lt = _launch_template(ctx, ec2, CHECK)
    name = ctx.unique_name("sim2real-xsvc-dist-")

    def distributions(fmt: str) -> list:
        return [{"region": ctx.region,
                 "s3ExportConfiguration": {"roleName": role, "diskImageFormat": fmt, "s3Bucket": bucket},
                 "launchTemplateConfigurations": [{"launchTemplateId": lt}]}]

    arn = _create_config(ctx, ib, name, distributions("VHD"), CHECK)
    for fmt in ("VHD", "VMDK", "RAW"):
        if fmt != "VHD":
            ib.update_distribution_configuration(
                distributionConfigurationArn=arn, distributions=distributions(fmt),
                clientToken=ctx.unique_name("tok-"))
        stored = _stored(ib, arn, fmt)
        assert len(stored) == 1, f"expected one regional distribution, read {stored!r}"
        export = stored[0]["s3ExportConfiguration"]
        assert export == {"roleName": role, "diskImageFormat": fmt, "s3Bucket": bucket}, (
            f"export for {fmt} read back as {export!r}")
        held = stored[0]["launchTemplateConfigurations"]
        assert [t["launchTemplateId"] for t in held] == [lt], (
            f"after the {fmt} write the distribution holds templates {held!r}, not the one created")
        assert held[0]["accountId"] == ctx.account, (
            f"the template's account defaulted to {held[0].get('accountId')!r}, not the caller's")

    assert _until_listed(ib, name) == [name], f"listing for {name!r} is not exactly that one name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
