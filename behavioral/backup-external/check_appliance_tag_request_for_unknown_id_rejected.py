"""appliance-tag-request-for-unknown-id-rejected."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appliance-tag-request-for-unknown-id-rejected"
GROUP = "tagging"
SERVICES = ["backup-external"]

_ARN_RE = re.compile(
    r"^arn:aws[a-z0-9-]{0,30}:backup-external:[a-z0-9-]{1,30}:[0-9]{12}:appliance:[a-zA-Z0-9-]{36}$"
)
# CreateAppliance checks that it can assume the role and that the role holds the platform permission;
# a just-created role or inline policy may not be visible to it yet.
_ROLE_NOT_READY = (
    "Appliance IAM Role cannot be assumed by AWS Backup External.",
    "Appliance IAM Role does not have the backup-external:AppliancePlatform permission.",
)
_SUBNET = ipaddress.ip_network("192.0.2.0/24")


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _create_appliance(bx, ctx, **kwargs):
    """CreateAppliance, retried a bounded number of times while the new role policy propagates."""
    for attempt in range(8):
        try:
            return bx.create_appliance(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            ready_later = err["Code"] == "ValidationException" and err.get("Message", "").startswith(
                _ROLE_NOT_READY
            )
            if not ready_later or attempt == 7 or _left(ctx, 300.0) < 60:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("CreateAppliance retries exhausted")


def _delete_appliance(bx, ctx, arn: str) -> None:
    """Delete the appliance unless it is already DELETED, then wait for the DELETED record."""
    if bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"] == "DELETED":
        return
    bx.delete_appliance(ApplianceArn=arn)
    deadline = time.monotonic() + max(30.0, min(180.0, _left(ctx, 300.0) - 20))
    status = None
    while time.monotonic() < deadline:
        status = bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
        if status == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"appliance not DELETED when the cleanup wait ran out (last status {status!r})")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource, UntagResource and ListTags naming an appliance that was never created are refused
    as not found and leave a real PENDING appliance's tag set as ListTags reports it, while the
    identical TagResource and UntagResource on that appliance succeed.
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    role = ctx.unique_name("sim2real-behav-bxappl-")
    name = ctx.unique_name("sim2real-behav-appliance-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="appliance-platform",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "backup-external:AppliancePlatform", "Resource": "*"}],
        }),
    )

    initial = {"sim2real": CHECK, "stage": "alpha"}
    created = _create_appliance(
        bx, ctx,
        ApplianceName=name,
        EnvironmentType="EC2",
        ApplianceIamRoleArn=role_arn,
        NodeFaultTolerance=1,
        NetworkConfiguration={
            "SubnetGateway": "192.0.2.1",
            "SubnetMask": str(_SUBNET.netmask),
            "DnsServers": ["192.0.2.53"],
            "NtpServers": ["169.254.169.123"],
        },
        Tags=initial,
    )
    arn = created["ApplianceArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_appliance(bx, ctx, arn), "ResourceNotFoundException"))

    assert _ARN_RE.match(arn), f"ApplianceArn has length {len(arn)} and does not match the appliance ARN form"
    assert f":{ctx.region}:{ctx.account}:appliance:" in arn, "ApplianceArn names another Region or account"
    # The activation token and the image are secrets: graded by presence and expiry only.
    assert isinstance(created.get("ActivationToken"), str) and created["ActivationToken"], (
        "CreateAppliance returned no ActivationToken"
    )
    assert isinstance(created.get("Image"), str) and created["Image"], "CreateAppliance returned no Image"
    assert created["ActivationTokenExpiresAt"] > created["CreatedAt"], (
        f"ActivationTokenExpiresAt {created['ActivationTokenExpiresAt']!r} is not after "
        f"CreatedAt {created['CreatedAt']!r}"
    )
    state = bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
    assert state == "PENDING", f"an appliance with no nodes reports {state!r}, expected 'PENDING'"

    # Positive control: the appliance's tags read back as created.
    first = bx.list_tags(ResourceArn=arn)["Tags"]
    assert first == initial, f"ListTags after create returned {first!r}, expected {initial!r}"

    # The same ARN form with an appliance id that was never created.
    never = f"{arn.rsplit(':', 1)[0]}:{uuid.uuid4()}"
    add = {"stage": "beta", "owner": "team-a"}
    for label, call in (
        ("TagResource", lambda: bx.tag_resource(ResourceArn=never, Tags=add)),
        ("UntagResource", lambda: bx.untag_resource(ResourceArn=never, TagKeys=["stage"])),
        ("ListTags", lambda: bx.list_tags(ResourceArn=never)),
    ):
        code, message = _refusal(call)
        assert code == "ResourceNotFoundException", f"{label} on an unknown appliance gave {code!r}: {message!r}"
        assert message == "Resource not found.", f"{label} on an unknown appliance said {message!r}"

    unchanged = bx.list_tags(ResourceArn=arn)["Tags"]
    assert unchanged == initial, f"refused tag requests changed the real appliance's tags to {unchanged!r}"

    # The identical requests on the real appliance succeed: tags merge and overwrite, then a key goes.
    bx.tag_resource(ResourceArn=arn, Tags=add)
    merged = bx.list_tags(ResourceArn=arn)["Tags"]
    expected = {"sim2real": CHECK, "stage": "beta", "owner": "team-a"}
    assert merged == expected, f"ListTags after TagResource returned {merged!r}, expected {expected!r}"

    bx.untag_resource(ResourceArn=arn, TagKeys=["stage"])
    remaining = bx.list_tags(ResourceArn=arn)["Tags"]
    expected = {"sim2real": CHECK, "owner": "team-a"}
    assert remaining == expected, f"ListTags after UntagResource returned {remaining!r}, expected {expected!r}"
    described = bx.get_appliance(ApplianceArn=arn).get("Tags")
    assert described == expected, f"GetAppliance Tags are {described!r}, ListTags said {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
