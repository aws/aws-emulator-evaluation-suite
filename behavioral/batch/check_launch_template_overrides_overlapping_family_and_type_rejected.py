"""launch-template-overrides-overlapping-family-and-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-overrides-overlapping-family-and-type-rejected"
GROUP = "launch-templates"
SERVICES = ["batch"]

_FAMILY = ["c5"]
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
}
_NODE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "ecs:RegisterContainerInstance", "ecs:DeregisterContainerInstance", "ecs:DiscoverPollEndpoint",
            "ecs:Poll", "ecs:StartTelemetrySession", "ecs:Submit*", "ecs:UpdateContainerInstancesState",
            "ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
            "logs:CreateLogStream", "logs:PutLogEvents",
        ],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """(code, message, request id) of the error ``fn`` raises; an accepted call raises with its response."""
    try:
        answer = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                exc.response["ResponseMetadata"]["RequestId"])
    raise AssertionError(f"the request was accepted: {answer!r}")


def _until(ctx, read, ready, what: str, cap_s: float):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 45.0))
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"waited too long for {what}; last read {value!r}")
        time.sleep(2)


def _lookup(batch, name: str):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _discard(ctx, batch, name: str) -> None:
    """Remove the environment if it exists: disable, delete, then wait until it is gone."""
    if _lookup(batch, name) is None:
        return
    env = _until(ctx, lambda: _lookup(batch, name),
                 lambda e: e is None or e["status"] not in ("CREATING", "UPDATING"), f"{name} to settle", 300.0)
    if env is not None and env["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        _until(ctx, lambda: _lookup(batch, name),
               lambda e: e is None or (e["state"] == "DISABLED" and e["status"] in ("VALID", "INVALID")),
               f"{name} to disable", 300.0)
    batch.delete_compute_environment(computeEnvironment=name)
    _until(ctx, lambda: _lookup(batch, name), lambda e: e is None or e["status"] == "DELETED",
           f"{name} to go away", 480.0)


def _instance_profile(ctx, iam, label: str) -> str:
    """A role and instance profile the environment's instances could run the container agent with."""
    name = ctx.unique_name("sim2real-ltol-node-")
    marks = [{"Key": "sim2real", "Value": label}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME), Tags=marks)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="node", PolicyDocument=json.dumps(_NODE_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="node"), "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=marks)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
                             "NoSuchEntity"))
    # fixed-wait: EC2 offers no read that shows a fresh instance profile has become resolvable.
    time.sleep(10)
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateComputeEnvironment refuses two launch template overrides whose targets overlap (a family and a
    type in it) with ClientException and creates nothing; overrides on two distinct types are accepted.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_LaunchTemplateSpecificationOverride.html
    """
    batch = ctx.client("batch")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-ltol-")
    marks = [{"Key": "sim2real", "Value": label}]
    net = ctx.network()
    profile_arn = _instance_profile(ctx, iam, label)

    templates = {}
    for role in ("default", "first", "second"):
        templates[role] = ctx.unique_name(f"sim2real-ltol-{role}-")
        ec2.create_launch_template(
            LaunchTemplateName=templates[role],
            LaunchTemplateData={"TagSpecifications": [{"ResourceType": "instance", "Tags": marks}]},
            TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
        )
        ctx.on_cleanup(_teardown(lambda n=templates[role]: ec2.delete_launch_template(LaunchTemplateName=n),
                                 "InvalidLaunchTemplateName.NotFoundException"))

    def request(name: str, first: str, second: str) -> dict:
        return {
            "computeEnvironmentName": name, "type": "MANAGED", "state": "ENABLED", "tags": {"sim2real": label},
            "computeResources": {
                "type": "EC2", "allocationStrategy": "BEST_FIT_PROGRESSIVE",
                "minvCpus": 0, "maxvCpus": 2, "instanceTypes": _FAMILY,
                "subnets": net.subnet_ids, "securityGroupIds": [net.security_group_id],
                "instanceRole": profile_arn, "tags": {"sim2real": label},
                "launchTemplate": {
                    "launchTemplateName": templates["default"], "version": "$Latest",
                    "overrides": [
                        {"launchTemplateName": templates["first"], "version": "$Latest",
                         "targetInstanceTypes": [first]},
                        {"launchTemplateName": templates["second"], "version": "$Latest",
                         "targetInstanceTypes": [second]},
                    ],
                },
            },
        }

    refused_name = ctx.unique_name("sim2real-ltol-no-")
    ctx.on_cleanup(lambda: _discard(ctx, batch, refused_name))
    code, message, request_id = _refused(
        lambda: batch.create_compute_environment(**request(refused_name, "c5", "c5.large")))
    expected = (
        "Error executing request, Exception : LaunchTemplate.overrides have overrides with overlapping "
        f"targetInstanceTypes/expanded families: ([c5.large],[c5]), RequestId: {request_id}"
    )
    assert (code, message) == ("ClientException", expected), (
        f"overrides on c5 and c5.large drew {code!r} {message!r}"
    )
    assert _lookup(batch, refused_name) is None, "the refused request left a compute environment behind"

    accepted_name = ctx.unique_name("sim2real-ltol-ok-")
    ctx.on_cleanup(lambda: _discard(ctx, batch, accepted_name))
    batch.create_compute_environment(**request(accepted_name, "c5.large", "c5.xlarge"))
    env = _until(ctx, lambda: _lookup(batch, accepted_name),
                 lambda e: e is not None and e["status"] in ("VALID", "INVALID"), "the control to validate", 300.0)
    assert env["status"] == "VALID", f"the control settled {env['status']!r}: {env.get('statusReason')!r}"
    held = env["computeResources"]["launchTemplate"]["overrides"]
    assert [(o["launchTemplateName"], o["targetInstanceTypes"]) for o in held] == [
        (templates["first"], ["c5.large"]), (templates["second"], ["c5.xlarge"])
    ], f"the control environment holds overrides {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
