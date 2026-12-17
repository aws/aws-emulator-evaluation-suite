"""stop-deployment-runs-no-further-lifecycle-events."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-deployment-runs-no-further-lifecycle-events"
GROUP = "state-machine"
SERVICES = ["codedeploy"]

_DONE = ("Succeeded", "Failed", "Stopped")
_TAG_KEY = "sim2real-cd-stop"
# The codes a deployment fails with while a just-created service role is not yet usable.
_ROLE_NOT_READY = ("IAM_ROLE_MISSING", "IAM_ROLE_PERMISSIONS")


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap):
    """A wait's cap, bounded by the runner's remaining time."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _until(ctx, read, done, cap, what):
    """Poll ``read`` until ``done`` holds on its value; raise naming the last value."""
    deadline = time.monotonic() + _left(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last value {value!r}")
        time.sleep(2)


def _bundle_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("appspec.yml", "version: 0.0\nos: linux\n")
    return buf.getvalue()


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-cd-stop-").lower()
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)

    def _drop():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _service_role(ctx, iam):
    name = ctx.unique_name("sim2real-cd-stop-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop():
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="find-targets",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "tag:GetResources"],
            "Resource": "*"}]}),
    )
    return arn


def _create_group(ctx, cd, app, group, role_arn, tag_value):
    """CreateDeploymentGroup, retried while the new role is not yet assumable."""
    deadline = time.monotonic() + _left(ctx, 120.0)
    for attempt in range(10):
        try:
            return cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=role_arn,
                onPremisesInstanceTagFilters=[
                    {"Key": _TAG_KEY, "Value": tag_value, "Type": "KEY_AND_VALUE"}],
            )["deploymentGroupId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or \
                    time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("CreateDeploymentGroup kept refusing the new service role")


def _target(cd, dep_id, instance):
    return cd.get_deployment_target(deploymentId=dep_id, targetId=instance)["deploymentTarget"]


def _start(ctx, cd, app, group, revision):
    """Create the deployment and wait until it leaves its first states.

    A new service role can be accepted by the group before CodeDeploy can assume it for a
    deployment; that first use is retried a bounded number of times.
    """
    for attempt in range(6):
        dep_id = cd.create_deployment(applicationName=app, deploymentGroupName=group,
                                      revision=revision)["deploymentId"]
        assert re.fullmatch(r"d-[A-Z0-9]{9}", dep_id), f"deployment id {dep_id!r} is not d-XXXXXXXXX"

        def _stop_at_cleanup(dep_id=dep_id):
            try:
                cd.stop_deployment(deploymentId=dep_id, autoRollbackEnabled=False)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DeploymentAlreadyCompletedException":
                    raise
            _until(ctx,
                   lambda: cd.get_deployment(deploymentId=dep_id)["deploymentInfo"]["status"],
                   lambda s: s in _DONE, 300.0, "the deployment to finish at cleanup")

        ctx.on_cleanup(_stop_at_cleanup)
        info = _until(
            ctx, lambda: cd.get_deployment(deploymentId=dep_id)["deploymentInfo"],
            lambda i: i["status"] in ("InProgress",) + _DONE, 300.0, "the deployment to start")
        code = (info.get("errorInformation") or {}).get("code")
        if info["status"] != "Failed" or code not in _ROLE_NOT_READY or attempt == 5:
            return dep_id, info
        time.sleep(min(2 ** (attempt + 1), 8))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """StopDeployment on an in-progress deployment ends it Stopped and turns its waiting agentless
    target's lifecycle events, each Pending before the stop, Skipped; later reads do not advance them.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/deployment-steps-server.html
    """
    cd = ctx.client("codedeploy")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = _bucket(ctx, s3)
    key = "bundles/app.zip"
    etag = s3.put_object(Bucket=bucket, Key=key, Body=_bundle_bytes())["ETag"].strip('"')
    revision = {"revisionType": "S3",
                "s3Location": {"bucket": bucket, "key": key, "bundleType": "zip", "eTag": etag}}
    role_arn = _service_role(ctx, iam)

    # An on-premises instance with no agent behind it: its deployment waits on it, never done.
    instance = ctx.unique_name("sim2real-cd-stop-host-")
    user_arn = f"arn:{partition}:iam::{ctx.account}:user/{ctx.unique_name('sim2real-cd-stop-u-')}"
    cd.register_on_premises_instance(instanceName=instance, iamUserArn=user_arn)
    ctx.on_cleanup(_teardown(lambda: cd.deregister_on_premises_instance(instanceName=instance),
                             "InstanceNotRegisteredException"))
    tag_value = ctx.unique_name("stop-")
    cd.add_tags_to_on_premises_instances(tags=[{"Key": _TAG_KEY, "Value": tag_value}],
                                         instanceNames=[instance])

    tag_filter = [{"Key": _TAG_KEY, "Value": tag_value, "Type": "KEY_AND_VALUE"}]
    _until(ctx, lambda: cd.list_on_premises_instances(registrationStatus="Registered",
                                                      tagFilters=tag_filter)["instanceNames"],
           lambda names: names == [instance], 120.0, "the tagged host to be listed")

    app = ctx.unique_name("sim2real-cd-stop-app-")
    group = ctx.unique_name("sim2real-cd-stop-dg-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: cd.delete_application(applicationName=app))
    _create_group(ctx, cd, app, group, role_arn, tag_value)

    dep_id, started = _start(ctx, cd, app, group, revision)
    assert started["status"] == "InProgress", (
        f"a deployment whose only target has no agent ended {started['status']!r} before any stop, "
        f"errorInformation {started.get('errorInformation')!r}"
    )
    targets = cd.list_deployment_targets(deploymentId=dep_id).get("targetIds", [])
    assert targets == [instance], f"the deployment's targets are {targets!r}, expected the host"

    names = ["ApplicationStop", "DownloadBundle", "BeforeInstall", "Install", "AfterInstall",
             "ApplicationStart", "ValidateService"]
    # Before the stop, the waiting target lists every event Pending: none is Skipped yet.
    before = _until(ctx, lambda: _target(cd, dep_id, instance)["instanceTarget"],
                    lambda t: t.get("lifecycleEvents"), 120.0, "the target to list its events")
    pending = [(e["lifecycleEventName"], e["status"]) for e in before["lifecycleEvents"]]
    assert pending == [(n, "Pending") for n in names], (
        f"the waiting target's lifecycle events are {pending!r}, expected each Pending"
    )

    cd.stop_deployment(deploymentId=dep_id, autoRollbackEnabled=False)
    info = _until(ctx, lambda: cd.get_deployment(deploymentId=dep_id)["deploymentInfo"],
                  lambda i: i["status"] in _DONE, 600.0, "the stopped deployment to finish")
    assert info["status"] == "Stopped", (
        f"the stopped deployment ended {info['status']!r}, errorInformation "
        f"{info.get('errorInformation')!r}"
    )

    # The stop turned every Pending event Skipped, and repeated reads do not advance them.
    reads = [_target(cd, dep_id, instance)["instanceTarget"] for _ in range(3)]
    events = [[(e["lifecycleEventName"], e["status"]) for e in t["lifecycleEvents"]] for t in reads]
    assert events[0] == [(n, "Skipped") for n in names], (
        f"the stopped target's lifecycle events are {events[0]!r}, expected each Skipped"
    )
    assert events[1] == events[0] and events[2] == events[0], (
        f"the stopped target's events changed between reads: {events!r}"
    )
    assert reads[0]["status"] == "Skipped", f"the stopped target reads {reads[0]['status']!r}"
    summary = cd.get_deployment_instance(deploymentId=dep_id,
                                         instanceId=instance)["instanceSummary"]
    seen = [(e["lifecycleEventName"], e["status"]) for e in summary["lifecycleEvents"]]
    assert (summary["status"], seen) == ("Skipped", events[0]), (
        f"GetDeploymentInstance reads {summary['status']!r} {seen!r}, unlike the target"
    )

    # Once the stop has completed, stopping again reports it as succeeded.
    again = cd.stop_deployment(deploymentId=dep_id)
    got = (again.get("status"), again.get("statusMessage"))
    want = ("Succeeded",
            "No more commands will be scheduled for execution in the deployment instances")
    assert got == want, f"a repeat StopDeployment answered {got!r}, expected {want!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
