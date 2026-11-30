"""asgssh-launch-template-latest-and-default-resolve-to-different-versions."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-launch-template-latest-and-default-resolve-to-different-versions"
GROUP = "derived-lookup"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Adding a KeyName in version 2 moves $Latest but not $Default, and v2 inherits v1's fields;
    ModifyLaunchTemplate then moves $Default to v2 while v1 stays keyless.
    """
    ec2 = ctx.client("ec2")
    key = ctx.unique_name("sim2real-asgssh-key-")
    ec2.create_key_pair(KeyName=key, TagSpecifications=_tagspec("key-pair", key))
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_key_pair(KeyName=key), f"key pair {key}"))
    base = {"InstanceType": "t3.micro",
            "IamInstanceProfile": {"Name": ctx.unique_name("sim2real-asgssh-profile-")},
            "MetadataOptions": {"HttpTokens": "required"}}
    name = ctx.unique_name("sim2real-asgssh-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=base,
        TagSpecifications=_tagspec("launch-template", name))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     f"launch template {lt_id}"))
    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="1",
        LaunchTemplateData={"KeyName": key})["LaunchTemplateVersion"]
    assert (v2["VersionNumber"], v2["DefaultVersion"]) == (2, False), (
        f"the new version should be 2 and not default; got {(v2['VersionNumber'], v2['DefaultVersion'])!r}")

    def resolve(selector: str) -> tuple[int, dict]:
        vs = ec2.describe_launch_template_versions(
            LaunchTemplateId=lt_id, Versions=[selector])["LaunchTemplateVersions"]
        assert len(vs) == 1, f"{selector} should resolve to one version; got {vs!r}"
        return vs[0]["VersionNumber"], vs[0]["LaunchTemplateData"]

    latest_no, latest = resolve("$Latest")
    assert latest_no == 2 and latest == {**base, "KeyName": key}, (
        f"$Latest should be v2 = v1's fields plus KeyName; got v{latest_no} {latest!r}")
    default_no, default = resolve("$Default")
    assert default_no == 1 and default == base and "KeyName" not in default, (
        f"$Default should still be the keyless v1; got v{default_no} {default!r}")

    ec2.modify_launch_template(LaunchTemplateId=lt_id, DefaultVersion="2")
    moved = (resolve("$Default")[0], resolve("1")[1].get("KeyName"))
    assert moved == (2, None), (
        f"after ModifyLaunchTemplate $Default should be v2 and v1 stay keyless; got {moved!r}")

def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call, so an id-only EC2 resource can be found by tag."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.
    A NotFound counts as done; anything else, or a dependency that never drains, raises.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5.0)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
