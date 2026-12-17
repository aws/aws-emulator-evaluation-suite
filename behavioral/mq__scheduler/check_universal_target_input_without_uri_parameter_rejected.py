"""universal-target-input-without-uri-parameter-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "universal-target-input-without-uri-parameter-rejected"
GROUP = "universal-target"
SERVICES = ["mq", "scheduler"]

_ACTION = "arn:aws:scheduler:::aws-sdk:mq:createTags"
_LEAD_S = 50
_TAG_BUDGET_S = 220


# timing:real-time — schedule: 50 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:eventing",
    "concern:data-plane", "dp:api", "plane:data", "plane:control", "timing:real-time",
)
def run(ctx) -> None:
    """A universal mq:createTags target needs its URI parameter ResourceArn inside Input beside the
    body: Input carrying only Tags is refused, and with both the schedule tags the configuration.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    mq = ctx.client("mq")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")

    created = mq.create_configuration(
        EngineType="ACTIVEMQ", Name=ctx.unique_name("sim2real-xsvc-uricfg-"),
        Tags={"sim2real": "true"},
    )
    cfg_id, cfg_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: mq.delete_configuration(ConfigurationId=cfg_id), "NotFoundException"
    ))
    role_arn = _tagging_role(ctx, iam, cfg_arn)

    key, value = ctx.unique_name("uri-"), ctx.unique_name("body-")
    whole = {"ResourceArn": cfg_arn, "Tags": {key: value}}
    body_only = {"Tags": {key: value}}

    good = ctx.unique_name("sim2real-xsvc-uri-ok-")
    _create_schedule(sch, good, _at_spec(role_arn, whole))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=good), "ResourceNotFoundException"))

    bad = ctx.unique_name("sim2real-xsvc-uri-no-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=bad), "ResourceNotFoundException"))
    refused = _refusal(lambda: sch.create_schedule(Name=bad, **_at_spec(role_arn, body_only)))
    assert refused == (
        "ValidationException",
        "Invalid RequestJson provided. Reason Request payload is missing the following "
        "field(s): ResourceArn.",
    ), (
        f"CreateSchedule whose Input omits the URI parameter answered {refused!r}"
    )
    missing = _refusal(lambda: sch.get_schedule(Name=bad))
    assert missing == ("ResourceNotFoundException", f"Schedule {bad} does not exist."), (
        f"GetSchedule of the refused schedule answered {missing!r}"
    )

    target = json.loads(sch.get_schedule(Name=good)["Target"]["Input"])
    assert target == whole, f"the accepted schedule's Input reads back as {target!r}"

    left = ctx.time_left()
    budget = _TAG_BUDGET_S if left is None else min(_TAG_BUDGET_S, max(left - 60, 30))
    deadline = time.monotonic() + budget
    while True:
        tags_now = mq.list_tags(ResourceArn=cfg_arn).get("Tags", {})
        if key in tags_now:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the createTags schedule did not tag the configuration within {budget:.0f}s; "
                f"tags are {tags_now!r}"
            )
        time.sleep(2)
    assert tags_now == {"sim2real": "true", key: value}, (
        f"the configuration's tags after the scheduled call are {tags_now!r}"
    )


def _at_spec(role_arn: str, body: dict) -> dict:
    due = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_LEAD_S)
    return {
        "ScheduleExpression": f"at({due.strftime('%Y-%m-%dT%H:%M:%S')})",
        "ScheduleExpressionTimezone": "UTC",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": _ACTION, "RoleArn": role_arn, "Input": json.dumps(body)},
    }


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagging_role(ctx, iam, cfg_arn: str) -> str:
    """A role Scheduler assumes that may only call mq:CreateTags on this configuration."""
    name = ctx.unique_name("sim2real-xsvc-urir-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]

    def drop() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="mq-tag")
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)
    iam.put_role_policy(RoleName=name, PolicyName="mq-tag", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "mq:CreateTags", "Resource": cfg_arn}],
    }))
    return arn


def _create_schedule(sch, name: str, spec: dict) -> None:
    """CreateSchedule, retried only while Scheduler cannot yet assume the new role."""
    for attempt in range(10):
        try:
            sch.create_schedule(Name=name, **spec)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "ValidationException"
                    or "assume" not in err.get("Message", "").lower() or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
