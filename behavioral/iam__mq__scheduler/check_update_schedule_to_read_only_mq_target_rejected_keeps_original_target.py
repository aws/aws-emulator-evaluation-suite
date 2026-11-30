"""update-schedule-to-read-only-mq-target-rejected-keeps-original-target."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-to-read-only-mq-target-rejected-keeps-original-target"
GROUP = "universal-target"
SERVICES = ["iam", "mq", "scheduler"]

_MQ = "arn:aws:scheduler:::aws-sdk:mq:"
_PROPAGATION_S = 120
_FIRE_WAIT_S = 200


@tags(
    "axis:rejection", "cap:c4", "concern:negative-classes", "concern:eventing",
    "concern:data-plane", "dp:api", "plane:data", "plane:control",
)
def run(ctx) -> None:
    """UpdateSchedule that points a working mq:createTags schedule at read-only mq:listConfigurations
    is refused; the schedule keeps its original target and still tags the configuration when due.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    mq = ctx.client("mq")
    sch = ctx.client("scheduler")

    made = mq.create_configuration(
        EngineType="ACTIVEMQ", Name=ctx.unique_name("sim2real-xsvc-upd-cfg-"),
        Tags={"sim2real": "true"},
    )
    cfg_id, cfg_arn = made["Id"], made["Arn"]
    ctx.on_cleanup(_ignore_gone(
        lambda: mq.delete_configuration(ConfigurationId=cfg_id), "NotFoundException"
    ))
    role_arn = _tagging_role(ctx, cfg_arn)

    marker = ctx.unique_name("m-")
    request = {"ResourceArn": cfg_arn, "Tags": {"scheduled-marker": marker}}
    schedule = ctx.unique_name("sim2real-xsvc-upd-sch-")

    def _spec(action: str, body: dict, delay_s: int) -> dict:
        when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=delay_s)
        return {
            "ScheduleExpression": f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})",
            "ScheduleExpressionTimezone": "UTC",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {"Arn": f"{_MQ}{action}", "RoleArn": role_arn, "Input": json.dumps(body)},
        }

    # Due far enough out that the refused update lands before the schedule fires.
    _create_once_role_assumable(sch, schedule, lambda: _spec("createTags", request, 75))
    ctx.on_cleanup(_ignore_gone(
        lambda: sch.delete_schedule(Name=schedule), "ResourceNotFoundException"
    ))
    before = sch.get_schedule(Name=schedule)

    code, message = _refused(lambda: sch.update_schedule(
        Name=schedule, **_spec("listConfigurations", {"MaxResults": 5}, 75)
    ))
    assert (code, message) == (
        "ValidationException",
        "Invalid RequestJson provided. Reason listConfigurations API is not supported.",
    ), f"UpdateSchedule to the read-only mq:listConfigurations target answered {(code, message)!r}"

    after = sch.get_schedule(Name=schedule)
    assert after["Target"]["Arn"] == f"{_MQ}createTags", (
        f"the refused update changed Target.Arn to {after['Target']['Arn']!r}"
    )
    assert json.loads(after["Target"]["Input"]) == request, (
        f"the refused update changed Target.Input to {after['Target']['Input']!r}"
    )
    assert after["ScheduleExpression"] == before["ScheduleExpression"], (
        f"the refused update moved the expression from {before['ScheduleExpression']!r} "
        f"to {after['ScheduleExpression']!r}"
    )

    stop = time.monotonic() + _FIRE_WAIT_S
    while True:
        current = mq.list_tags(ResourceArn=cfg_arn).get("Tags", {})
        if current.get("scheduled-marker") == marker:
            break
        if time.monotonic() > stop:
            raise AssertionError(
                f"the schedule kept after the refused update never ran mq:createTags within "
                f"{_FIRE_WAIT_S}s; configuration tags are {current!r}"
            )
        time.sleep(2)


def _refused(call) -> tuple[str, str]:
    """The (Code, Message) ``call`` is refused with; raises if it succeeds."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


def _ignore_gone(undo, gone_code: str):
    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise
    return _go


def _tagging_role(ctx, cfg_arn: str) -> str:
    """An execution role trusted by the scheduler that may only run mq:CreateTags on one config."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-updmq-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="mq-create-tags", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "mq:CreateTags", "Resource": cfg_arn}],
    }))
    return arn


def _remove_role(iam, role: str) -> None:
    try:
        for inline in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=inline)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_once_role_assumable(sch, name: str, spec) -> None:
    """Create the schedule, retrying only while the new role is not yet assumable."""
    stop = time.monotonic() + _PROPAGATION_S
    for attempt in range(10):
        try:
            sch.create_schedule(Name=name, **spec())
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", "").lower():
                raise
            if attempt == 9 or time.monotonic() > stop:
                raise
        time.sleep(min(2 ** attempt, 15))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
