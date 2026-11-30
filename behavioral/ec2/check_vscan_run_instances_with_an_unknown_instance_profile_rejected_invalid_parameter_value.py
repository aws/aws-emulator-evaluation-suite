"""vscan-run-instances-with-an-unknown-instance-profile-rejected-invalid-parameter-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-run-instances-with-an-unknown-instance-profile-rejected-invalid-parameter-value"
GROUP = "instance-launch"
SERVICES = ["ec2"]

_SSM_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_AL2_LATEST_PARAM = "/aws/service/ami-amazon-linux-latest/amzn2-ami-hvm-x86_64-gp2"
_INSTANCE_TYPE = "t3.micro"


def _code(exc):
    return exc.response.get("Error", {}).get("Code")


def _poll(probe, predicate, timeout_s, interval_s=5.0, what=""):
    """Poll probe() until predicate(result); AssertionError on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s}s (last observed: {last!r})"
            )
        time.sleep(interval_s)


def _delete_with_retry(fn, *, gone=(), busy=("DependencyViolation", "InvalidParameterDependency"),
                       attempts=40, delay=5.0):
    """Delete, tolerating 'already gone' and retrying 'still referenced'."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = _code(exc)
            if code in gone:
                return None
            if code in busy and attempt < attempts - 1:
                time.sleep(delay)
                continue
            raise


def _instance_profile(ctx, scenario):
    """An instance profile whose role carries AmazonSSMManagedInstanceCore."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-vscan-")
    trust = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":'
             '{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}')
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                    Description="sim2real vscan managed instance role",
                    Tags=[{"Key": "sim2real", "Value": scenario}])

    def _drop_role():
        try:
            iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY)
        except ClientError as exc:
            if _code(exc) != "NoSuchEntity":
                raise
        _delete_with_retry(lambda: iam.delete_role(RoleName=name),
                           gone=("NoSuchEntity",), busy=("DeleteConflict",))

    ctx.on_cleanup(_drop_role)
    iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY)
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": scenario}])

    def _drop_profile():
        _delete_with_retry(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=name), gone=("NoSuchEntity",),
            busy=("DeleteConflict",))
        _delete_with_retry(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                           gone=("NoSuchEntity",), busy=("DeleteConflict",))

    ctx.on_cleanup(_drop_profile)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DryRun RunInstances naming an instance profile that does not exist is refused with
    InvalidParameterValue, while the identical DryRun naming a real instance profile — once it has
    propagated — answers DryRunOperation ("would have succeeded")."""
    scenario = "vscan-profile-dryrun"
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AL2_LATEST_PARAM)["Parameter"]["Value"]
    profile = _instance_profile(ctx, scenario)

    def _dry(name):
        try:
            ec2.run_instances(DryRun=True, ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1,
                              MaxCount=1, IamInstanceProfile={"Name": name})
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        return "ACCEPTED-WITHOUT-DRYRUN", None

    control = _poll(lambda: _dry(profile), lambda c: c[0] == "DryRunOperation", timeout_s=120,
                    interval_s=5.0, what=f"DryRun with the real profile {profile} converging")
    assert control == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"control DryRun answered {control!r}"
    )

    unknown = ctx.unique_name("sim2real-vscan-missing-")
    got = _dry(unknown)
    assert got == (
        "InvalidParameterValue",
        f"Value ({unknown}) for parameter iamInstanceProfile.name is invalid. "
        "Invalid IAM Instance Profile name",
    ), (
        f"a DryRun naming the nonexistent profile {unknown!r} must be refused with that exact "
        f"message, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
