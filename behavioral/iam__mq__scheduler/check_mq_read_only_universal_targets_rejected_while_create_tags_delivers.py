"""mq-read-only-universal-targets-rejected-while-create-tags-delivers."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mq-read-only-universal-targets-rejected-while-create-tags-delivers"
GROUP = "universal-target"
SERVICES = ["iam", "mq", "scheduler"]

_SDK = "arn:aws:scheduler:::aws-sdk:mq:"
_ROLE_RETRY_S = 120
_DELIVERY_S = 200


@tags(
    "axis:rejection", "cap:c4", "concern:negative-classes", "concern:eventing",
    "concern:data-plane", "dp:api", "plane:data", "plane:control",
)
def run(ctx) -> None:
    """A schedule whose universal target is a read-only Amazon MQ action (describe, list) is
    refused and never created, while one targeting mq:createTags fires and tags the configuration.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    mq = ctx.client("mq")
    sch = ctx.client("scheduler")

    cfg = mq.create_configuration(
        EngineType="ACTIVEMQ", Name=ctx.unique_name("sim2real-xsvc-mqcfg-"),
        Tags={"sim2real": "true"},
    )
    cfg_id, cfg_arn = cfg["Id"], cfg["Arn"]
    ctx.on_cleanup(_swallow_missing(
        lambda: mq.delete_configuration(ConfigurationId=cfg_id), "NotFoundException"
    ))
    role_arn = _scheduler_role(ctx, cfg_arn)

    tag_key = ctx.unique_name("fired-")
    tag_value = ctx.unique_name("v-")
    good = ctx.unique_name("sim2real-xsvc-sch-ok-")
    _create_with_role_retry(sch, good, lambda: _one_shot(
        f"{_SDK}createTags", role_arn,
        {"ResourceArn": cfg_arn, "Tags": {tag_key: tag_value}},
    ))
    ctx.on_cleanup(_swallow_missing(
        lambda: sch.delete_schedule(Name=good), "ResourceNotFoundException"
    ))

    refused = {
        "describeConfiguration": {"ConfigurationId": cfg_id},
        "listTags": {"ResourceArn": cfg_arn},
    }
    for action, body in refused.items():
        name = ctx.unique_name("sim2real-xsvc-sch-ro-")
        code, message = _refusal(lambda n=name, a=action, b=body: sch.create_schedule(
            Name=n, **_one_shot(f"{_SDK}{a}", role_arn, b)
        ))
        assert (code, message) == (
            "ValidationException",
            f"Invalid RequestJson provided. Reason {action} API is not supported.",
        ), f"CreateSchedule with the read-only mq:{action} target answered {(code, message)!r}"
        missing, _ = _refusal(lambda n=name: sch.get_schedule(Name=n))
        assert missing == "ResourceNotFoundException", (
            f"GetSchedule of the refused mq:{action} schedule answered {missing!r}, "
            f"expected ResourceNotFoundException"
        )

    deadline = time.monotonic() + _DELIVERY_S
    while True:
        seen = mq.list_tags(ResourceArn=cfg_arn).get("Tags", {})
        if seen.get(tag_key) == tag_value:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the mq:createTags schedule never tagged its configuration within "
                f"{_DELIVERY_S}s; tags are {seen!r}"
            )
        time.sleep(2)
    assert seen.get("sim2real") == "true", (
        f"the configuration's create-time tag was lost after the scheduled createTags: {seen!r}"
    )


def _one_shot(arn: str, role_arn: str, body: dict) -> dict:
    """A one-time schedule due shortly, invoking ``arn`` with ``body`` as its request."""
    due = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=45)
    return {
        "ScheduleExpression": f"at({due.strftime('%Y-%m-%dT%H:%M:%S')})",
        "ScheduleExpressionTimezone": "UTC",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": arn, "RoleArn": role_arn, "Input": json.dumps(body)},
    }


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _swallow_missing(undo, code: str):
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return _run


def _scheduler_role(ctx, cfg_arn: str) -> str:
    """A role the scheduler assumes, allowed only to tag this one MQ configuration."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-schmq-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    iam.put_role_policy(RoleName=name, PolicyName="tag-config", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "mq:CreateTags", "Resource": cfg_arn}],
    }))
    return arn


def _drop_role(iam, name: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_with_role_retry(sch, name: str, build) -> None:
    """CreateSchedule, waiting out the new role's propagation (a bounded ValidationException)."""
    deadline = time.monotonic() + _ROLE_RETRY_S
    for attempt in range(10):
        try:
            sch.create_schedule(Name=name, **build())
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", "").lower():
                raise
            if time.monotonic() > deadline or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
