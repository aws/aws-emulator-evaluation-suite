"""create-schedule-kms-context-names-the-group-same-name-in-other-group-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-kms-context-names-the-group-same-name-in-other-group-rejected"
GROUP = "encryption"
SERVICES = ["scheduler"]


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


def _refusal_of(fn) -> tuple[str, str]:
    """Return the refusal ``fn`` meets as (code, message); raise if it is accepted."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"refusal expected, the service accepted it: {accepted!r}")


def _key_policy_for(root_arn: str, schedule_arns: list[str]) -> str:
    """Account root administers the key; data keys only for the listed schedule ARNs."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "KeyAdministration", "Effect": "Allow", "Principal": {"AWS": root_arn},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "DataKeysForListedSchedulesOnly", "Effect": "Deny", "Principal": "*",
             "Action": "kms:GenerateDataKey", "Resource": "*",
             "Condition": {"StringNotEquals": {
                 "kms:EncryptionContext:aws:scheduler:schedule:arn": schedule_arns}}},
        ],
    })


def _drop_schedule(sch, name: str, group: str) -> None:
    """Delete one schedule from ``group`` and poll until GetSchedule reports it missing."""
    try:
        sch.delete_schedule(Name=name, GroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + 20
    while True:
        try:
            sch.get_schedule(Name=name, GroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{group}/{name} still present 20 s after DeleteSchedule")
        time.sleep(2)


def _drop_group(sch, group: str) -> None:
    """Delete the schedule group and poll until it is gone."""
    try:
        sch.delete_schedule_group(Name=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + 20
    while True:
        try:
            sch.get_schedule_group(Name=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"schedule group {group} still present 20 s after its delete")
        time.sleep(2)


def _settled(call, **request) -> dict:
    """Send ``call`` again with backoff while a new role or key policy is still propagating."""
    gap = 2.0
    for attempt in range(10):
        try:
            return call(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(gap)
        gap = min(gap * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The aws:scheduler:schedule:arn context carries the schedule's group: a key scoped to the
    default-group ARN admits that schedule and refuses the same name in another group until the
    key policy also lists that group's ARN.
    """
    sch = ctx.client("scheduler")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-kmsgrp-")
    group = ctx.unique_name("sim2real-kmsgrp-g-")
    role_name = ctx.unique_name("sim2real-kmsgrp-role-")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    root_arn = f"arn:{partition}:iam::{ctx.account}:root"
    base = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/"
    default_arn, grouped_arn = f"{base}default/{name}", f"{base}{group}/{name}"

    meta = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=_key_policy_for(root_arn, [default_arn]),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))
    assert re.fullmatch(
        rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}",
        key_arn,
    ), f"CreateKey ARN is not of the documented form: {key_arn!r}"

    group_arn = sch.create_schedule_group(
        Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ScheduleGroupArn"]
    ctx.on_cleanup(lambda: _drop_group(sch, group))
    assert group_arn == (
        f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule-group/{group}"
    ), f"CreateScheduleGroup answered {group_arn!r}"

    bus_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:event-bus/default"
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole ARN is not of the documented form: {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="events-and-decrypt",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn},
                {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="events-and-decrypt"),
        "NoSuchEntity",
    ))

    body = {
        "Name": name,
        "ScheduleExpression": "rate(2 days)",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "State": "DISABLED",
        "KmsKeyArn": key_arn,
        "Target": {
            "Arn": bus_arn,
            "RoleArn": role_arn,
            "Input": json.dumps({"group-scope": name}),
            "EventBridgeParameters": {"DetailType": "sim2real.group", "Source": "sim2real.group"},
        },
    }

    ctx.on_cleanup(lambda: _drop_schedule(sch, name, "default"))
    in_default = _settled(sch.create_schedule, **body)
    assert in_default["ScheduleArn"] == default_arn, (
        f"the default-group schedule was created as {in_default['ScheduleArn']!r}"
    )

    ctx.on_cleanup(lambda: _drop_schedule(sch, name, group))
    got = _refusal_of(lambda: sch.create_schedule(GroupName=group, **body))
    assert got == (
        "ValidationException",
        f"Unable to access the KMS key {key_arn}. Check that the key exists, and that the IAM "
        "principal you use to call EventBridge Scheduler has permission to access the key, "
        "then try again.",
    ), f"the same name in another group answered {got!r}"

    missing = _refusal_of(lambda: sch.get_schedule(Name=name, GroupName=group))
    assert missing == ("ResourceNotFoundException", f"Schedule {name} does not exist."), (
        f"after the refusal GetSchedule in the other group answered {missing!r}"
    )

    kms.put_key_policy(
        KeyId=key_id, PolicyName="default",
        Policy=_key_policy_for(root_arn, [default_arn, grouped_arn]),
    )
    in_group = _settled(sch.create_schedule, GroupName=group, **body)
    assert in_group["ScheduleArn"] == grouped_arn, (
        f"once its group ARN was listed the schedule was created as {in_group['ScheduleArn']!r}"
    )
    read = sch.get_schedule(Name=name, GroupName=group)
    assert (read["GroupName"], read.get("KmsKeyArn")) == (group, key_arn), (
        f"GetSchedule in the other group shows group {read['GroupName']!r} and a "
        f"{'matching' if read.get('KmsKeyArn') == key_arn else 'different'} key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
