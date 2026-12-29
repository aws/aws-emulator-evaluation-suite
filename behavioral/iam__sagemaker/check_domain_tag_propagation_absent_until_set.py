"""domain-tag-propagation-absent-until-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-tag-propagation-absent-until-set"
GROUP = "domain-settings"
SERVICES = ["iam", "sagemaker"]

_DOMAIN_WAIT_S = 900.0
_ROLE_ATTEMPTS = 10


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _settle(ctx, read, done, what: str):
    """Poll ``read`` until ``done`` accepts it, within the domain wait and the time left."""
    deadline = time.monotonic() + _cap(ctx, _DOMAIN_WAIT_S)
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _domain_status(sm, domain_id: str) -> str:
    try:
        return sm.describe_domain(DomainId=domain_id)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return "Gone"
        raise


def _efs_present(efs, fs_id: str) -> bool:
    try:
        efs.describe_file_systems(FileSystemId=fs_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "FileSystemNotFound":
            return False
        raise
    return True


def _remove_domain(ctx, sm, ec2, efs, domain_id: str, vpc_id: str) -> None:
    """Delete the domain with its home EFS, wait until both are gone, then delete the two NFS
    security groups SageMaker made in the VPC, which DeleteDomain leaves in place."""
    status = _domain_status(sm, domain_id)
    if status != "Gone":
        fs_id = sm.describe_domain(DomainId=domain_id).get("HomeEfsFileSystemId")
        if status != "Deleting":
            _settle(ctx, lambda: _domain_status(sm, domain_id),
                    lambda s: s in ("InService", "Failed", "Gone"), "the domain before delete")
            sm.delete_domain(DomainId=domain_id, RetentionPolicy={"HomeEfsFileSystem": "Delete"})
        _settle(ctx, lambda: _domain_status(sm, domain_id), lambda s: s == "Gone",
                "the domain's delete")
        if fs_id:
            _settle(ctx, lambda: _efs_present(efs, fs_id), lambda p: not p,
                    "the domain's home file system delete")
    names = [f"security-group-for-inbound-nfs-{domain_id}",
             f"security-group-for-outbound-nfs-{domain_id}"]
    groups = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": names}],
    )["SecurityGroups"]
    # Each group's rules name the other, so every rule goes before either group.
    for group in groups:
        if group.get("IpPermissions"):
            ec2.revoke_security_group_ingress(GroupId=group["GroupId"],
                                              IpPermissions=group["IpPermissions"])
        if group.get("IpPermissionsEgress"):
            ec2.revoke_security_group_egress(GroupId=group["GroupId"],
                                             IpPermissions=group["IpPermissionsEgress"])
    for group in groups:
        try:
            ec2.delete_security_group(GroupId=group["GroupId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
                raise


def _create_domain(sm, name: str, role_arn: str, vpc_id: str, subnet: str) -> str:
    """CreateDomain without TagPropagation; a role not yet visible to SageMaker is retried."""
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            return sm.create_domain(
                DomainName=name, AuthMode="IAM", DefaultUserSettings={"ExecutionRole": role_arn},
                VpcId=vpc_id, SubnetIds=[subnet], Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["DomainId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _ROLE_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain created without TagPropagation describes no TagPropagation; UpdateDomain setting
    ENABLED and then DISABLED makes each read back, and the deleted domain no longer describes.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_CreateDomain.html
    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateDomain.html
    """
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")
    ec2 = ctx.client("ec2")
    efs = ctx.client("efs")
    net = ctx.network()

    role = ctx.unique_name("sim2real-xsvc-domrole-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-dom-")
    domain_id = _create_domain(sm, name, role_arn, net.vpc_id, net.subnet_ids[0])
    ctx.on_cleanup(lambda d=domain_id: _remove_domain(ctx, sm, ec2, efs, d, net.vpc_id))

    ready = _settle(ctx, lambda: sm.describe_domain(DomainId=domain_id),
                    lambda d: d["Status"] in ("InService", "Failed"), "the new domain")
    assert ready["Status"] == "InService", f"the domain ended {ready['Status']!r}"
    assert "TagPropagation" not in ready, (
        f"a domain created without TagPropagation reports {ready['TagPropagation']!r}")
    assert ready["DefaultUserSettings"]["ExecutionRole"] == role_arn, (
        f"the domain's execution role reads {ready['DefaultUserSettings']['ExecutionRole']!r}")

    for setting in ("ENABLED", "DISABLED"):
        sm.update_domain(DomainId=domain_id, TagPropagation=setting)
        updated = _settle(ctx, lambda: sm.describe_domain(DomainId=domain_id),
                          lambda d, want=setting: d["Status"] in ("Failed", "Update_Failed") or (
                              d["Status"] == "InService" and d.get("TagPropagation") == want),
                          f"the update to {setting}")
        assert updated["Status"] == "InService", (
            f"the domain updated to {setting} ended {updated['Status']!r}")
        assert updated.get("TagPropagation") == setting, (
            f"after UpdateDomain set {setting} the domain reports {updated.get('TagPropagation')!r}")

    _remove_domain(ctx, sm, ec2, efs, domain_id, net.vpc_id)
    try:
        sm.describe_domain(DomainId=domain_id)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError("the deleted domain still describes")
    assert gone == ("ResourceNotFound", f"Domain [{ready['DomainArn']}] does not exist."), (
        f"DescribeDomain on the deleted domain answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
