"""distribution-naming-a-launch-template-deleted-in-ec2-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-naming-a-launch-template-deleted-in-ec2-rejected"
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


def _export_target(ctx, s3, iam, label: str) -> tuple[str, str, str]:
    """A bucket, a VM Import/Export role allowed to write disk images into it, and the partition."""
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
    return bucket, role, partition


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _until_gone_in_ec2(ec2, name: str, budget_s: float = 60.0) -> None:
    """Return once EC2 lists no launch template called ``name``."""
    deadline = time.monotonic() + budget_s
    while True:
        found = ec2.describe_launch_templates(
            Filters=[{"Name": "launch-template-name", "Values": [name]}])["LaunchTemplates"]
        if not found:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"EC2 still lists {len(found)} template(s) by the deleted name")
        time.sleep(2)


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A distribution naming a launch template deleted in EC2 is refused with EC2's own not-found
    code and message and nothing is stored under the requested name; the same request naming a
    live template is created.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/cr-upd-ami-distribution-settings.html
    """
    ib, ec2 = ctx.client("imagebuilder"), ctx.client("ec2")
    bucket, role, partition = _export_target(ctx, ctx.client("s3"), ctx.client("iam"), CHECK)
    live = _launch_template(ctx, ec2, CHECK)
    deleted = _launch_template(ctx, ec2, CHECK)
    deleted_name = ec2.describe_launch_templates(
        LaunchTemplateIds=[deleted])["LaunchTemplates"][0]["LaunchTemplateName"]
    ec2.delete_launch_template(LaunchTemplateId=deleted)
    _until_gone_in_ec2(ec2, deleted_name)
    name = ctx.unique_name("sim2real-xsvc-dist-")

    def distributions(lt: str) -> list:
        return [{"region": ctx.region,
                 "s3ExportConfiguration": {"roleName": role, "diskImageFormat": "RAW", "s3Bucket": bucket},
                 "launchTemplateConfigurations": [{"launchTemplateId": lt}]}]

    code, message = _refusal(lambda: _create_config(ctx, ib, name, distributions(deleted), CHECK))
    assert code == "InvalidLaunchTemplateId.NotFound", f"refused with code {code!r}"
    assert message == f"The specified launch template, with template ID {deleted}, does not exist.", (
        f"refused with message {message!r}")
    never_stored = (f"arn:{partition}:imagebuilder:{ctx.region}:{ctx.account}"
                    f":distribution-configuration/{name.lower()}")
    code, message = _refusal(lambda: ib.get_distribution_configuration(
        distributionConfigurationArn=never_stored))
    assert code == "ResourceNotFoundException", f"reading the refused name answered code {code!r}"
    assert message == ("The following required resource 'DistributionConfiguration' cannot be"
                       f" found: '{never_stored}'."), (
        f"reading the refused name answered message {message!r}")

    arn = _create_config(ctx, ib, name, distributions(live), CHECK)
    held = _stored(ib, arn, "RAW")[0]["launchTemplateConfigurations"]
    assert [t["launchTemplateId"] for t in held] == [live], (
        f"the control holds templates {held!r}, not the live one it named")
    assert _until_listed(ib, name) == [name], f"listing for {name!r} is not exactly that one name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
