"""repo-upgrade-on-boot-without-custom-ami-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repo-upgrade-on-boot-without-custom-ami-rejected"
GROUP = "custom-ami"
SERVICES = ["emr"]

RELEASE = "emr-7.9.0"
# Every request carries this out-of-range level, refused once the custom AMI rules pass, so no
# request in this check can start a cluster.
UNLAUNCHABLE_LEVEL = 0
LEVEL_REFUSAL = ("ValidationException", "Invalid step concurrency level. Allowed level is from 1 to 256")
AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
TAG = [{"Key": "sim2real", "Value": "repo-upgrade-needs-ami"}]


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
    """RepoUpgradeOnBoot is a custom AMI option: RunJobFlow refuses NONE or SECURITY on a cluster with
    no CustomAmiId, and each of them passes that rule once a CustomAmiId is set.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-custom-ami.html
    """
    emr = ctx.client("emr")
    iam = ctx.client("iam")
    ami = ctx.client("ssm").get_parameter(Name=AL2023_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the public Amazon Linux parameter held {ami!r}, not an AMI id"
    since = datetime.now(timezone.utc) - timedelta(minutes=5)
    service_role, profile = _roles(ctx, iam)
    name = ctx.unique_name("sim2real-emr-repo-upgrade-")
    needs_ami = ("ValidationException", "Using repo upgrade on boot option requires custom AMI.")

    for option in ("NONE", "SECURITY"):
        with_ami = _request(name, service_role, profile, None, (None, None))
        with_ami["CustomAmiId"] = ami
        with_ami["RepoUpgradeOnBoot"] = option
        control = _refusal(ctx, emr, with_ami)
        assert control == LEVEL_REFUSAL, (
            f"RepoUpgradeOnBoot {option} with a CustomAmiId should leave only the step level refused, "
            f"got {control!r}"
        )

    for option in ("NONE", "SECURITY"):
        params = _request(name, service_role, profile, None, (None, None))
        params["RepoUpgradeOnBoot"] = option
        got = _refusal(ctx, emr, params)
        assert got == needs_ami, f"RepoUpgradeOnBoot {option} with no CustomAmiId drew {got!r}"

    clusters = []
    for page in emr.get_paginator("list_clusters").paginate(CreatedAfter=since):
        clusters.extend(c["Name"] for c in page["Clusters"])
    assert name not in clusters, f"a refused RunJobFlow left a cluster named {name!r} behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
