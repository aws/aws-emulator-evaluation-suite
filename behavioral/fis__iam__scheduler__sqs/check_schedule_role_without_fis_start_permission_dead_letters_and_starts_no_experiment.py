"""schedule-role-without-fis-start-permission-dead-letters-and-starts-no-experiment."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-role-without-fis-start-permission-dead-letters-and-starts-no-experiment"
GROUP = "permission"
SERVICES = ["fis", "iam", "scheduler", "sqs"]

_START_EXPERIMENT = "arn:aws:scheduler:::aws-sdk:fis:startExperiment"
_TAG_VALUE = "fis-start-permission"
_LEAD_S = 45
_TERMINAL = {"completed", "stopped", "failed", "cancelled"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60))


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _role(ctx, principal: str, statements: list) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-fisperm-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name, PolicyName="inline",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
    return arn


def _queue(ctx, sqs) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-fisperm-dlq-")[:80],
                           tags={"sim2real": _TAG_VALUE})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _experiments(fis, template_id: str) -> list:
    out, token = [], None
    while True:
        kw = {"experimentTemplateId": template_id, "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = fis.list_experiments(**kw)
        out.extend(page.get("experiments", []))
        token = page.get("nextToken")
        if not token:
            return out


def _settle_experiments(fis, template_id: str, budget_s: float = 150.0) -> None:
    """Stop every experiment of the template and wait until each is in a terminal state."""
    deadline = time.monotonic() + budget_s
    while True:
        live = [e for e in _experiments(fis, template_id)
                if e["state"]["status"] not in _TERMINAL]
        if not live:
            return
        for e in live:
            if e["state"]["status"] in ("pending", "initiating", "running"):
                try:
                    fis.stop_experiment(id=e["id"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in ("ConflictException",
                                                             "ResourceNotFoundException"):
                        raise
        if time.monotonic() > deadline:
            raise AssertionError(f"experiments still live after {budget_s}s: {live!r}")
        time.sleep(2)


def _template(ctx, fis, role_arn: str, label: str) -> tuple[str, str]:
    """A wait-only experiment template; returns (id, arn)."""
    tid = tarn = None
    delay = 2.0
    for attempt in range(10):
        try:
            tid = fis.create_experiment_template(
                description=f"sim2real hold {label}",
                roleArn=role_arn,
                stopConditions=[{"source": "none"}],
                targets={},
                actions={"hold": {"actionId": "aws:fis:wait",
                                  "parameters": {"duration": "PT1M"}}},
                tags={"sim2real": _TAG_VALUE},
            )["experimentTemplate"]
            tid, tarn = tid["id"], tid["arn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda t=tid: fis.delete_experiment_template(id=t),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(lambda t=tid: _settle_experiments(fis, t))
    return tid, tarn


def _receive_all(sqs, url: str) -> list:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                              MessageAttributeNames=["All"]).get("Messages", [])
    return got


# timing:real-time — schedule: 45 s https://docs.aws.amazon.com/fis/latest/userguide/experiment-scheduler.html
@tags(
    "axis:negative-delivery",
    "cap:c7",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A schedule whose role lacks fis:StartExperiment starts no experiment and dead-letters FIS's
    AccessDeniedException, while a twin on the same role calls the FIS action the role does allow.

    Reference: https://docs.aws.amazon.com/fis/latest/userguide/getting-started.html
    """
    fis = ctx.client("fis")
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    fis_role = _role(ctx, "fis.amazonaws.com", [])
    control_tid, control_arn = _template(ctx, fis, fis_role, "control")
    denied_tid, denied_arn = _template(ctx, fis, fis_role, "denied")
    control_dlq_url, control_dlq_arn = _queue(ctx, sqs)
    denied_dlq_url, denied_dlq_arn = _queue(ctx, sqs)

    # The one broken thing: the role may tag both templates and feed both DLQs, but holds no
    # fis:StartExperiment.
    invoker = _role(ctx, "scheduler.amazonaws.com", [
        {"Effect": "Allow", "Action": "fis:TagResource", "Resource": [control_arn, denied_arn]},
        {"Effect": "Allow", "Action": "sqs:SendMessage",
         "Resource": [control_dlq_arn, denied_dlq_arn]},
    ])
    marker = ctx.unique_name("control-")
    legs = [
        ("control", "arn:aws:scheduler:::aws-sdk:fis:tagResource",
         {"ResourceArn": control_arn, "Tags": {"fired": marker}}, control_dlq_arn),
        ("denied", _START_EXPERIMENT,
         {"ExperimentTemplateId": denied_tid, "ClientToken": f"s2r-{denied_tid}"}, denied_dlq_arn),
    ]
    names = {}
    for label, target_arn, payload, dlq in legs:
        name = ctx.unique_name(f"sim2real-xsvc-fisperm-{label}-")[:64]
        delay = 2.0
        for attempt in range(10):
            when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_LEAD_S)
            try:
                sch.create_schedule(
                    Name=name,
                    ScheduleExpression=f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})",
                    ScheduleExpressionTimezone="UTC",
                    FlexibleTimeWindow={"Mode": "OFF"},
                    State="ENABLED",
                    Target={
                        "Arn": target_arn,
                        "RoleArn": invoker,
                        "Input": json.dumps(payload),
                        "RetryPolicy": {"MaximumRetryAttempts": 0,
                                        "MaximumEventAgeInSeconds": 300},
                        "DeadLetterConfig": {"Arn": dlq},
                    },
                )
                break
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                    raise
                if attempt == 9:
                    raise
                time.sleep(delay)
                delay = min(delay * 1.5, 10.0)
        ctx.on_cleanup(_teardown(lambda n=name: sch.delete_schedule(Name=n),
                                 "ResourceNotFoundException"))
        names[label] = name

    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    fired, dead = None, []
    while fired is None or not dead:
        if fired is None:
            fired = fis.get_experiment_template(id=control_tid)["experimentTemplate"].get(
                "tags", {}).get("fired")
        if not dead:
            dead = _receive_all(sqs, denied_dlq_url)
        if fired is not None and dead:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"control tag fired={fired!r}, denied leg dead letters={dead!r}, "
                f"control leg dead letters={_receive_all(sqs, control_dlq_url)!r}"
            )
        time.sleep(2)

    assert fired == marker, f"the control schedule tagged fired={fired!r}, expected {marker!r}"
    assert len(dead) == 1, f"the denied schedule dead-lettered {len(dead)} messages: {dead!r}"
    attrs = {k: v.get("StringValue") for k, v in dead[0].get("MessageAttributes", {}).items()}
    assert attrs.get("ERROR_CODE") == "AccessDeniedException", (
        f"the dead letter carries ERROR_CODE {attrs.get('ERROR_CODE')!r}; attributes {attrs!r}"
    )
    # The message names the denied action and the template it was refused on.
    message = attrs.get("ERROR_MESSAGE") or ""
    assert "not authorized to perform: fis:StartExperiment" in message and denied_arn in message, (
        f"the dead letter carries ERROR_MESSAGE {message!r}"
    )
    assert attrs.get("TARGET_ARN") == _START_EXPERIMENT, (
        f"the dead letter names TARGET_ARN {attrs.get('TARGET_ARN')!r}"
    )
    expected_schedule = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/default/{names['denied']}"
    assert attrs.get("SCHEDULE_ARN") == expected_schedule, (
        f"the dead letter names SCHEDULE_ARN {attrs.get('SCHEDULE_ARN')!r}, expected {expected_schedule!r}"
    )
    body = json.loads(dead[0]["Body"])
    assert body == legs[1][2], f"the dead letter body is {body!r}, expected {legs[1][2]!r}"

    stray = _experiments(fis, denied_tid)
    assert stray == [], f"the denied schedule started experiments anyway: {stray!r}"
    leaked = _receive_all(sqs, control_dlq_url)
    assert leaked == [], f"the control schedule also dead-lettered: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
