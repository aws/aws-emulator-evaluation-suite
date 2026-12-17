"""thing-group-identifiers-resolve-as-greengrass-deployment-target."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-group-identifiers-resolve-as-greengrass-deployment-target"
GROUP = "deployment-target"
SERVICES = ["greengrassv2", "iot"]

_GROUP_ID_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")


def _gone_ok(undo, *missing):
    """Cleanup wrapper: the resource's own not-found codes mean done, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _wait_for(read, done, budget_s, label):
    """Re-read every 2 s until ``done(value)``; raise naming the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _retire_deployment(gg, deployment_id):
    """Cancel an ACTIVE deployment, wait for it to leave ACTIVE, then delete it."""
    try:
        status = gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        _wait_for(lambda: gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"],
                  lambda s: s != "ACTIVE", 60, f"deployment {deployment_id} after cancel")
    _gone_ok(lambda: gg.delete_deployment(deploymentId=deployment_id),
             "ResourceNotFoundException")()


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateThingGroup returns the group's name, ARN and id; IoT reads back the same identifiers,
    and Greengrass accepts that ARN as a deployment target whose IoT job targets exactly that group.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/manual-installation.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-fleet-")
    made = iot.create_thing_group(thingGroupName=group,
                                  tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: iot.delete_thing_group(thingGroupName=group),
                            "ResourceNotFoundException"))

    assert made["thingGroupName"] == group, (
        f"CreateThingGroup echoed name {made.get('thingGroupName')!r}, expected {group!r}")
    expected_suffix = f":{ctx.account}:thinggroup/{group}"
    group_arn = made["thingGroupArn"]
    assert group_arn.startswith("arn:") and group_arn.endswith(expected_suffix), (
        f"thingGroupArn {group_arn!r} does not end with {expected_suffix!r}")
    assert group_arn.split(":")[2:4] == ["iot", ctx.region], (
        f"thingGroupArn service/region are {group_arn.split(':')[2:4]!r}, "
        f"expected ['iot', {ctx.region!r}]")
    group_id = made["thingGroupId"]
    assert group_id and set(group_id) <= _GROUP_ID_CHARS, (
        f"thingGroupId has shape {len(group_id)} chars outside [a-zA-Z0-9-]")

    described = iot.describe_thing_group(thingGroupName=group)
    assert (described["thingGroupArn"], described["thingGroupId"]) == (group_arn, group_id), (
        "DescribeThingGroup disagrees with CreateThingGroup on arn/id: "
        f"arn equal={described['thingGroupArn'] == group_arn}, "
        f"id equal={described['thingGroupId'] == group_id}")

    listed = {g["groupName"]: g["groupArn"]
              for page in iot.get_paginator("list_thing_groups").paginate(namePrefixFilter=group)
              for g in page["thingGroups"]}
    assert listed.get(group) == group_arn, (
        f"ListThingGroups under the group's own prefix gave {sorted(listed)!r}; "
        f"group present={group in listed}")

    dep = gg.create_deployment(targetArn=group_arn, deploymentName=group, components={},
                               tags={"sim2real": CHECK})
    dep_id = dep["deploymentId"]
    ctx.on_cleanup(lambda d=dep_id: _retire_deployment(gg, d))

    fetched = gg.get_deployment(deploymentId=dep_id)
    assert fetched["targetArn"] == group_arn, (
        f"GetDeployment targetArn equal to the group ARN: {fetched['targetArn'] == group_arn}")

    for_target = [d["deploymentId"]
                  for page in gg.get_paginator("list_deployments").paginate(
                      targetArn=group_arn, historyFilter="ALL")
                  for d in page["deployments"]]
    assert for_target == [dep_id], (
        f"ListDeployments for the group ARN returned {len(for_target)} deployment(s); "
        f"own deployment present={dep_id in for_target}")

    job = iot.describe_job(jobId=dep["iotJobId"])["job"]
    assert job["targets"] == [group_arn], (
        f"the deployment's IoT job targets {len(job['targets'])} ARN(s); "
        f"equal to [group ARN]={job['targets'] == [group_arn]}")
    assert job["targetSelection"] == "CONTINUOUS", (
        f"a thing-group deployment's IoT job has targetSelection {job['targetSelection']!r}, "
        "expected 'CONTINUOUS'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
