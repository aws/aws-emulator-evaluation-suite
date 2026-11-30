"""asgssh-default-nacl-delete-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-default-nacl-delete-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPC's default network ACL refuses deletion even with no subnet attached, while an
    unassociated custom ACL in the same VPC deletes cleanly — the refusal is about defaultness,
    not associations."""
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    default = _default_acl(ec2, vpc)
    assert default["Associations"] == [], (
        f"a subnet-less VPC's default ACL holds no association; got {default['Associations']!r}")

    default_id = default["NetworkAclId"]
    code, message = _error(lambda: ec2.delete_network_acl(NetworkAclId=default_id))
    assert (code, message) == (
        "InvalidParameterValue", f"cannot delete default network ACL {default_id}"), (
        f"deleting the default ACL {default_id!r} must be refused; got {(code, message)!r}")
    again = _default_acl(ec2, vpc)
    assert again["NetworkAclId"] == default_id, (
        f"the default ACL must survive the refusal; now {again['NetworkAclId']!r}")

    # Positive control: an unassociated CUSTOM ACL in the same VPC deletes.
    custom = _nacl(ctx, ec2, vpc)
    ec2.delete_network_acl(NetworkAclId=custom)
    code, message = _absent_error(lambda: ec2.describe_network_acls(NetworkAclIds=[custom]))
    assert (code, message) == (
        "InvalidNetworkAclID.NotFound", f"The networkAcl ID '{custom}' does not exist"), (
        f"the custom ACL should be gone; describing it returned {(code, message)!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining; raise otherwise.

    A NotFound counts as done. Anything else, or a dependency that never drains by the deadline,
    raises — the runner records it in cleanup_detail rather than losing the leak silently.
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
                raise
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc)))
    return vpc


def _nacl(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    acl = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = acl["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id)))
    return acl_id


def _default_acl(ec2, vpc: str) -> dict:
    acls = ec2.describe_network_acls(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                              {"Name": "default", "Values": ["true"]}])["NetworkAcls"]
    assert len(acls) == 1, f"a VPC has exactly one default network ACL; {vpc} reports {acls!r}"
    return acls[0]

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
