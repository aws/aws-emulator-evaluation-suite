"""agent-download-rejects-unlisted-platform."""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'agent-download-rejects-unlisted-platform'
GROUP = 'agent-download'
SERVICES = ['backup-external']

# The appliance's own network: TEST-NET-1 (RFC 5737), built from its integer form.
_NET = ipaddress.IPv4Network((0xC0000200, 24))
# What CreateAppliance answers while a new role or its policy is still propagating.
_PROPAGATING = (
    "Appliance IAM Role cannot be assumed by AWS Backup External. "
    "Update its trust policy and retry in a few seconds.",
    "Appliance IAM Role does not have the backup-external:AppliancePlatform permission. "
    "Grant it and retry in a few seconds.",
)
_BAD_PLATFORM = (
    "1 validation error detected: Value at 'platform' failed to satisfy constraint: "
    "Member must satisfy enum value set: [WINDOWS, LINUX_RPM, LINUX_SUSE_RPM, LINUX_SCRIPT, "
    "LINUX_DEB]"
)
_NO_AGENT = "No compatible agent found for the specified appliance"
_PLATFORMS = ("WINDOWS", "LINUX_RPM", "LINUX_SUSE_RPM", "LINUX_DEB", "LINUX_SCRIPT")
_APPLIANCE_ARN = r"^arn:aws[a-z0-9-]*:backup-external:[a-z0-9-]+:\d{12}:appliance:[a-zA-Z0-9-]{36}$"


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _make_role(ctx, iam) -> str:
    """A role only this account's appliances may assume, as the appliance guide prescribes."""
    name = ctx.unique_name("sim2real-bx-dl-")
    partition = iam.meta.partition
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:{partition}:backup-external:*:{ctx.account}:appliance:*"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    platform = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "backup-external:AppliancePlatform", "Resource": "*"},
            {
                "Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
                "Condition": {"StringEquals": {"cloudwatch:namespace": "AWS/Backup/Appliance"}},
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="appliance-platform",
                        PolicyDocument=json.dumps(platform))
    ctx.on_cleanup(lambda: _gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="appliance-platform"),
        "NoSuchEntity"))
    return arn


def _delete_appliance(bx, arn: str) -> None:
    """Delete the appliance and wait until a read no longer finds it live."""
    _gone(lambda: bx.delete_appliance(ApplianceArn=arn), "ResourceNotFoundException")
    for attempt in range(60):
        try:
            status = bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"appliance still {status!r} after its delete")


def _create_appliance(ctx, bx, role_arn: str) -> str:
    """A VMware appliance record that waits for nodes that never come, so it stays PENDING."""
    hosts = list(_NET.hosts())
    request = dict(
        ApplianceName=ctx.unique_name("sim2real-bx-dl-"),
        EnvironmentType="VMWARE",
        ApplianceIamRoleArn=role_arn,
        NodeFaultTolerance=1,
        NetworkConfiguration={
            "SubnetGateway": str(hosts[0]),
            "SubnetMask": str(_NET.netmask),
            "DnsServers": [str(hosts[1])],
            "NtpServers": [str(hosts[2])],
        },
        ClientToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    for attempt in range(8):
        try:
            out = bx.create_appliance(**request)
            break
        except ClientError as exc:
            # A just-created role and its policy take a few seconds to reach the service.
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err["Message"] not in _PROPAGATING:
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    arn = out["ApplianceArn"]
    ctx.on_cleanup(lambda a=arn: _delete_appliance(bx, a))
    assert re.match(_APPLIANCE_ARN, arn), f"ApplianceArn has an unexpected shape: {arn!r}"
    assert out.get("ActivationToken"), "CreateAppliance returned no ActivationToken"
    expires = out["ActivationTokenExpiresAt"]
    now = datetime.datetime.now(datetime.timezone.utc)
    assert expires > now, f"ActivationTokenExpiresAt {expires.isoformat()} is not in the future"
    return arn


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a success raises, naming only its keys."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    keys = sorted(k for k in result if k != "ResponseMetadata")
    raise AssertionError(f"expected a refusal, but the call succeeded with members {keys!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetAgentDownload refuses a platform outside its exact, case-sensitive allowed values as invalid
    input; each allowed platform passes validation only, as an appliance with no nodes has no agent.
    """
    bx = ctx.client("backup-external")
    iam = ctx.client("iam")
    arn = _create_appliance(ctx, bx, _make_role(ctx, iam))

    for platform in _PLATFORMS:
        got = _refusal(lambda p=platform: bx.get_agent_download(ApplianceArn=arn, Platform=p))
        assert got == ("ResourceNotFoundException", _NO_AGENT), (
            f"allowed platform {platform} on an appliance with no nodes was answered {got!r}"
        )
    for platform in ("MACOS", "linux_rpm"):
        got = _refusal(lambda p=platform: bx.get_agent_download(ApplianceArn=arn, Platform=p))
        assert got == ("ValidationException", _BAD_PLATFORM), (
            f"platform {platform} was answered {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
