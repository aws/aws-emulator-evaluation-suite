"""asglf-template-kms-reference-stored-verbatim-in-every-form."""

from __future__ import annotations


from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-template-kms-reference-stored-verbatim-in-every-form"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "kms"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch template stores a block device's KmsKeyId exactly as given -- key id, key ARN,
    alias name or alias ARN -- without resolving it, and KMS DescribeKey resolves every stored
    form back to the same underlying key.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    key = _key(ctx, "ref")
    alias = "alias/" + ctx.unique_name("sim2real-asglf-")
    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))
    alias_arn = key["Arn"].split(":key/")[0] + ":" + alias
    forms = [key["KeyId"], key["Arn"], alias, alias_arn]

    lt = _launch_template(ctx, _template_data(ctx, forms[0]))
    for ref in forms[1:]:
        ec2.create_launch_template_version(
            LaunchTemplateId=lt["LaunchTemplateId"], SourceVersion="1",
            LaunchTemplateData={"BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {
                "VolumeSize": 8, "VolumeType": "gp3", "Encrypted": True, "KmsKeyId": ref,
                "DeleteOnTermination": True}}]})
    vers = ec2.describe_launch_template_versions(
        LaunchTemplateId=lt["LaunchTemplateId"], Versions=["1", "2", "3", "4"])[
        "LaunchTemplateVersions"]
    stored = [v["LaunchTemplateData"]["BlockDeviceMappings"][0]["Ebs"]["KmsKeyId"]
              for v in sorted(vers, key=lambda v: v["VersionNumber"])]
    assert stored == forms, f"the template stored {stored!r}, it was given {forms!r}"
    resolved = {ref: kms.describe_key(KeyId=ref)["KeyMetadata"]["KeyId"] for ref in stored}
    assert set(resolved.values()) == {key["KeyId"]}, f"the stored forms resolve to {resolved!r}"


_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _key(ctx, label: str) -> dict:
    """A fresh symmetric customer key; its 7-day scheduled deletion is registered first."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=ctx.unique_name(f"sim2real-asglf-{label}-"),
                          Tags=[{"TagKey": "sim2real", "TagValue": "asglf"}])["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(
        KeyId=meta["KeyId"], PendingWindowInDays=7), "NotFoundException"))
    return meta


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only the resource's own
    not_found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template_data(ctx, key_ref, *, encrypted=True, instance_type="t3.micro") -> dict:
    """Launch template data for one encrypted root volume under a customer key."""
    ami = ctx.client("ssm").get_parameter(Name=_AL2023_PARAM)["Parameter"]["Value"]
    ebs = {"VolumeSize": 8, "VolumeType": "gp3", "DeleteOnTermination": True}
    if encrypted is not None:
        ebs["Encrypted"] = encrypted
    if key_ref is not None:
        ebs["KmsKeyId"] = key_ref
    return {"ImageId": ami, "InstanceType": instance_type,
            "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": ebs}],
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real", "Value": "asglf"}]}]}


def _launch_template(ctx, data: dict) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asglf-lt-")
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data)[
        "LaunchTemplate"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(
        LaunchTemplateId=lt["LaunchTemplateId"]), "InvalidLaunchTemplateId.NotFound"))
    return lt


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
