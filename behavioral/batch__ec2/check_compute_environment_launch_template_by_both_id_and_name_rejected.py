"""compute-environment-launch-template-by-both-id-and-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compute-environment-launch-template-by-both-id-and-name-rejected"
GROUP = "validation"
SERVICES = ["batch", "ec2"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
}
_REFUSAL = (
    "Error executing request, Exception : One of LaunchTemplateId and LaunchTemplateName "
    "or LaunchTemplate.Overrides is required., RequestId: "
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """(code, message, request id) of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the compute environment was accepted: {result!r}")


def _wait_for(ctx, read, ok, what: str, cap_s: float):
    """Re-read until ``ok`` accepts the value, within the cap and the check's remaining time."""
    remaining = ctx.time_left()
    remaining = 1200.0 if remaining is None else remaining
    deadline = time.monotonic() + max(10.0, min(cap_s, remaining - 60.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _described(batch, name: str):
    """The named compute environment as Batch describes it, or None when none exists."""
    rows = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return rows[0] if rows else None


def _remove_environment(ctx, batch, name: str) -> None:
    """Disable and delete the compute environment, returning only once Batch reports it gone."""
    if _described(batch, name) is None:
        return
    _wait_for(ctx, lambda: _described(batch, name),
              lambda ce: ce is None or ce["status"] not in ("CREATING", "UPDATING"),
              f"{name} to leave CREATING/UPDATING", 300.0)
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _wait_for(ctx, lambda: _described(batch, name),
              lambda ce: ce is None or (ce["state"] == "DISABLED" and ce["status"] in ("VALID", "INVALID")),
              f"{name} to be disabled", 300.0)
    batch.delete_compute_environment(computeEnvironment=name)
    _wait_for(ctx, lambda: _described(batch, name),
              lambda ce: ce is None or ce["status"] == "DELETED",
              f"{name} to be deleted", 480.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A managed compute environment naming its EC2 launch template by both id and name is refused with
    ClientException and none is created, though EC2 resolves that id and that name to the same template;
    the same request naming the template by its id alone is accepted and becomes VALID.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_LaunchTemplateSpecification.html
    """
    batch = ctx.client("batch")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-xsvc-")
    tag_list = [{"Key": "sim2real", "Value": label}]
    net = ctx.network()

    role = ctx.unique_name("sim2real-xsvc-node-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=tag_list)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    profile_arn = iam.create_instance_profile(InstanceProfileName=role, Tags=tag_list)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=role), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=role, RoleName=role), "NoSuchEntity"))

    template = ctx.unique_name("sim2real-xsvc-lt-")
    created = ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"TagSpecifications": [{"ResourceType": "instance", "Tags": tag_list}]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag_list}],
    )["LaunchTemplate"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))
    template_id = created["LaunchTemplateId"]
    assert template_id.startswith("lt-"), f"launch template id has an unexpected form: {template_id!r}"

    # Each reference alone resolves to this one template in EC2.
    by_id = ec2.describe_launch_templates(LaunchTemplateIds=[template_id])["LaunchTemplates"]
    by_name = ec2.describe_launch_templates(LaunchTemplateNames=[template])["LaunchTemplates"]
    assert [t["LaunchTemplateName"] for t in by_id] == [template], f"id resolves to {by_id!r}"
    assert [t["LaunchTemplateId"] for t in by_name] == [template_id], f"name resolves to {by_name!r}"

    name = ctx.unique_name("sim2real-xsvc-ce-")
    ctx.on_cleanup(lambda: _remove_environment(ctx, batch, name))

    def create(reference: dict):
        return batch.create_compute_environment(
            computeEnvironmentName=name,
            type="MANAGED",
            state="ENABLED",
            computeResources={
                "type": "EC2",
                "minvCpus": 0,
                "maxvCpus": 2,
                "instanceTypes": ["c5.large"],
                "subnets": net.subnet_ids,
                "securityGroupIds": [net.security_group_id],
                "instanceRole": profile_arn,
                "launchTemplate": {**reference, "version": "$Latest"},
                "tags": {"sim2real": label},
            },
            tags={"sim2real": label},
        )

    code, message, request_id = _refused(
        lambda: create({"launchTemplateId": template_id, "launchTemplateName": template}))
    assert (code, message) == ("ClientException", _REFUSAL + request_id), (
        f"expected ClientException {_REFUSAL + '<request id>'!r}, got {code!r} {message!r}"
    )
    left = _described(batch, name)
    assert left is None, f"the refused request left a compute environment in status {left.get('status')!r}"

    # Legal neighbour: the identical request with the template named by its id alone.
    accepted = create({"launchTemplateId": template_id})
    assert accepted["computeEnvironmentName"] == name, f"accepted a different name: {accepted!r}"
    settled = _wait_for(ctx, lambda: _described(batch, name),
                        lambda ce: ce is not None and ce["status"] not in ("CREATING", "UPDATING"),
                        f"{name} to finish creating", 300.0)
    assert (settled["status"], settled["state"]) == ("VALID", "ENABLED"), (
        f"the id-only compute environment is {settled['status']!r}/{settled['state']!r}: "
        f"{settled.get('statusReason')!r}"
    )
    assert settled["computeResources"]["launchTemplate"]["launchTemplateId"] == template_id, (
        f"the accepted environment references {settled['computeResources'].get('launchTemplate')!r}"
    )
    still = ec2.describe_launch_templates(LaunchTemplateIds=[template_id])["LaunchTemplates"]
    assert [t["LatestVersionNumber"] for t in still] == [1], f"the template changed: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
