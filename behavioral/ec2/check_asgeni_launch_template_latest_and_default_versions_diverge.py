"""asgeni-launch-template-latest-and-default-versions-diverge."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "asgeni-launch-template-latest-and-default-versions-diverge"
GROUP = "versioning"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """$Latest and $Default resolve to different versions once a second version exists: a version
    created from SourceVersion inherits every field it does not override, $Latest names it, and
    $Default keeps naming version 1.
    """
    ec2 = ctx.client("ec2")
    v1 = {"InstanceType": "t3.micro", "MetadataOptions": {"HttpTokens": "required"},
          "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {
              "VolumeSize": 100, "VolumeType": "gp3", "DeleteOnTermination": True}}]}
    name = ctx.unique_name("sim2real-asgeni-lt-")
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=v1,
                                    TagSpecifications=_spec(ctx, "launch-template"))
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_launch_template(LaunchTemplateName=name)))
    lt_id = lt["LaunchTemplate"]["LaunchTemplateId"]
    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="1",
        LaunchTemplateData={"InstanceType": "t3.small"})["LaunchTemplateVersion"]
    assert v2["VersionNumber"] == 2 and v2["DefaultVersion"] is False, (
        f"the second version reports number {v2['VersionNumber']!r} default "
        f"{v2['DefaultVersion']!r}, expected 2 and False"
    )

    def ver(alias):
        return ec2.describe_launch_template_versions(
            LaunchTemplateId=lt_id, Versions=[alias])["LaunchTemplateVersions"][0]

    latest, default = ver("$Latest"), ver("$Default")
    assert (latest["VersionNumber"], default["VersionNumber"]) == (2, 1), (
        f"$Latest -> {latest['VersionNumber']!r}, $Default -> {default['VersionNumber']!r}; "
        f"expected 2 and 1"
    )
    assert latest["LaunchTemplateData"]["InstanceType"] == "t3.small", latest["LaunchTemplateData"]
    assert default["LaunchTemplateData"] == v1, (
        f"version 1 changed: {default['LaunchTemplateData']!r}"
    )
    inherited = {k: v for k, v in latest["LaunchTemplateData"].items() if k != "InstanceType"}
    want = {k: v for k, v in v1.items() if k != "InstanceType"}
    assert inherited == want, (
        f"version 2 (from SourceVersion 1) carries {inherited!r}, expected the inherited {want!r}"
    )
    meta = ec2.describe_launch_templates(LaunchTemplateIds=[lt_id])["LaunchTemplates"][0]
    assert (meta["LatestVersionNumber"], meta["DefaultVersionNumber"]) == (2, 1), (
        f"DescribeLaunchTemplates reports latest {meta['LatestVersionNumber']!r} default "
        f"{meta['DefaultVersionNumber']!r}"
    )


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; a not-found answer means this check already removed it, not a leak."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
