"""fleet-instance-type-custom-ami-id-over-256-characters-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fleet-instance-type-custom-ami-id-over-256-characters-rejected"
GROUP = "custom-ami"
SERVICES = ["emr"]

RELEASE = "emr-7.9.0"
# Every request carries this out-of-range level, refused once the custom AMI rules pass, so no
# request in this check can start a cluster.
UNLAUNCHABLE_LEVEL = 0
# InstanceTypeConfig.CustomAmiId length bound in the service model.
MAX_AMI_ID = 256
TAG = [{"Key": "sim2real", "Value": "type-ami-length"}]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _trust(principal):
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]})


def _roles(ctx, iam):
    """A service role and an instance profile of this check, each torn down in reverse order."""
    service_role = ctx.unique_name("sim2real-emr-svc-")
    iam.create_role(RoleName=service_role, Tags=TAG,
                    AssumeRolePolicyDocument=_trust("elasticmapreduce.amazonaws.com"))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=service_role), "NoSuchEntity"))
    node_role = ctx.unique_name("sim2real-emr-node-")
    iam.create_role(RoleName=node_role, Tags=TAG, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=node_role), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=node_role, Tags=TAG)
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=node_role),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node_role, RoleName=node_role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node_role, RoleName=node_role), "NoSuchEntity"))
    return service_role, node_role


def _request(name, service_role, profile, primary_ami, core_amis):
    def type_config(instance_type, ami):
        cfg = {"InstanceType": instance_type, "WeightedCapacity": 1}
        if ami is not None:
            cfg["CustomAmiId"] = ami
        return cfg
    return {
        "Name": name,
        "ReleaseLabel": RELEASE,
        "ServiceRole": service_role,
        "JobFlowRole": profile,
        "StepConcurrencyLevel": UNLAUNCHABLE_LEVEL,
        "Tags": TAG,
        "Instances": {
            "KeepJobFlowAliveWhenNoSteps": False,
            "InstanceFleets": [
                {"InstanceFleetType": "MASTER", "TargetOnDemandCapacity": 1,
                 "InstanceTypeConfigs": [type_config("m5.xlarge", primary_ami)]},
                {"InstanceFleetType": "CORE", "TargetOnDemandCapacity": 1,
                 "InstanceTypeConfigs": [type_config("m5.xlarge", core_amis[0]),
                                         type_config("m5a.xlarge", core_amis[1])]},
            ],
        },
    }


def _refusal(ctx, emr, params):
    """(code, message) RunJobFlow refuses params with, waiting out a new profile's propagation."""
    unseen_profile = f"Invalid InstanceProfile: {params['JobFlowRole']}."
    delay = 1.0
    for _ in range(10):
        try:
            resp = emr.run_job_flow(**params)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if got[1] != unseen_profile:
                return got
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        cluster = resp["JobFlowId"]
        ctx.on_cleanup(lambda c=cluster: emr.terminate_job_flows(JobFlowIds=[c]))
        raise AssertionError(f"RunJobFlow accepted a request AWS refuses and started cluster {cluster!r}")
    raise AssertionError(f"the new instance profile never became visible to RunJobFlow: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Each InstanceTypeConfig's CustomAmiId is length-bounded at 256 on its own: 257 characters on the
    second core entry is refused at that entry's path, while 256 passes on to the AMI id check.
    """
    emr = ctx.client("emr")
    iam = ctx.client("iam")
    since = datetime.now(timezone.utc) - timedelta(minutes=5)
    service_role, profile = _roles(ctx, iam)
    name = ctx.unique_name("sim2real-emr-ami-length-")
    at_bound = "ami-" + "0" * (MAX_AMI_ID - len("ami-"))
    past_bound = at_bound + "0"

    control = _refusal(ctx, emr, _request(name, service_role, profile, at_bound, (at_bound, at_bound)))
    assert control == ("ValidationException", f"AMI id: {at_bound} is not valid"), (
        f"a {MAX_AMI_ID}-character CustomAmiId should pass the length bound and fail only as an AMI id, "
        f"got {control!r}"
    )

    got = _refusal(ctx, emr, _request(name, service_role, profile, at_bound, (at_bound, past_bound)))
    path = "instances.instanceFleets.2.member.instanceTypeConfigs.2.member.customAmiId"
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{past_bound}' at '{path}' failed to satisfy constraint: "
        f"Member must have length less than or equal to {MAX_AMI_ID}",
    ), f"a {MAX_AMI_ID + 1}-character CustomAmiId on the second core entry drew {got!r}"

    clusters = []
    for page in emr.get_paginator("list_clusters").paginate(CreatedAfter=since):
        clusters.extend(c["Name"] for c in page["Clusters"])
    assert name not in clusters, f"a refused RunJobFlow left a cluster named {name!r} behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
