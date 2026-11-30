"""sfn-list-state-machines-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sfn-list-state-machines-in-a-not-opted-in-region-rejected"
GROUP = "state-machine-inventory-region-sweep"
SERVICES = ["ec2", "iam", "stepfunctions"]

_DEFINITION = json.dumps({"StartAt": "Done", "States": {"Done": {"Type": "Pass", "End": True}}})


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    # A machine can stay DELETING for minutes; wait it out so the role is deleted after it.
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"state machine still {status!r} 600 s after DeleteStateMachine")


def _drop_role(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStateMachines in a Region the account has not opted in to is refused with
    UnrecognizedClientException, while the account's Region lists the state machine the check made.
    """
    dark = [r["RegionName"] for r in ctx.client("ec2").describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"]
        if r["OptInStatus"] == "not-opted-in"]
    assert dark, "DescribeRegions returned no Region whose OptInStatus is not-opted-in"
    assert ctx.region not in dark, f"{ctx.region!r} is reported not-opted-in"
    remote_region = sorted(dark)[0]

    iam, sfn = ctx.client("iam"), ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sfn-optin-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                     "Principal": {"Service": "states.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=name: _drop_role(iam, r))

    # Step Functions refuses a role it cannot assume yet; retry while the new role propagates.
    give_up = time.monotonic() + 150
    while True:
        try:
            machine = sfn.create_state_machine(name=name, definition=_DEFINITION, roleArn=role_arn,
                                               tags=[{"key": "sim2real", "value": name}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if time.monotonic() > give_up:
                raise AssertionError(f"the new role was still not assumable by Step Functions after 150 s: "
                                     f"{exc.response['Error']['Message']!r}") from exc
            time.sleep(2)
    ctx.on_cleanup(lambda a=machine: _drop_machine(sfn, a))
    assert machine == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}", (
        f"CreateStateMachine returned {machine!r}")
    mine = [m for p in sfn.get_paginator("list_state_machines").paginate()
            for m in p["stateMachines"] if m["stateMachineArn"] == machine]
    assert [m["type"] for m in mine] == ["STANDARD"], f"ListStateMachines in {ctx.region} gave {mine!r}"

    try:
        page = ctx.client("stepfunctions", region=remote_region).list_state_machines()
    except ClientError as exc:
        refusal = exc.response["Error"]
    else:
        raise AssertionError(f"ListStateMachines in the not-opted-in Region {remote_region!r} answered {page!r}")
    assert refusal["Code"] == "UnrecognizedClientException", (
        f"ListStateMachines in {remote_region!r} raised {refusal['Code']!r}")
    assert refusal["Message"] == "The security token included in the request is invalid.", (
        f"the refusal message was {refusal['Message']!r}")

    status = sfn.describe_state_machine(stateMachineArn=machine)["status"]
    assert status == "ACTIVE", f"the home state machine is {status!r} after the refused call"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
