"""log-group-target-timestamp-not-a-json-path-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-group-target-timestamp-not-a-json-path-rejected"
GROUP = "validation"
SERVICES = ["logs", "pipes", "sqs"]

_MARK = {"sim2real": "pipes-logs-timestamp"}
# The JsonPath pattern the model declares for CloudWatchLogsParameters.Timestamp.
_JSON_PATH = r"^\$(\.[\w/_-]+(\[(\d+|\*)\])*)*$"


def _ignore_absent(fn, *codes: str):
    """Run a delete; the resource's own not-found codes count as done, other errors raise."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _refusal(fn):
    """``(code, message)`` of the refused call; a success raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _poll(fn, about: str, limit_s: float):
    end = time.monotonic() + limit_s
    while True:
        out = fn()
        if out:
            return out
        if time.monotonic() > end:
            raise AssertionError(f"{about} not reached in {limit_s:.0f}s")
        time.sleep(2)


def _until_no_pipes(pipes, names: list) -> None:
    """Teardown: wait for DescribePipe to answer NotFoundException for each name, at most 45 s in all."""
    end = time.monotonic() + 45
    for name in names:
        while True:
            try:
                pipes.describe_pipe(Name=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    break
                raise
            if time.monotonic() > end:
                raise AssertionError(f"pipe {name} survived 45s of teardown")
            time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log-group pipe target whose Timestamp is not a JSON path is refused with
    ValidationException and no pipe exists, while the same pipe with a JSON path is created and runs.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    pipes = ctx.client("pipes")

    group = ctx.unique_name("/sim2real-xsvc/pipes-ts-")
    logs.create_log_group(logGroupName=group, tags=_MARK)
    ctx.on_cleanup(_ignore_absent(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    matches = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
               if g["logGroupName"] == group]
    assert len(matches) == 1, f"{len(matches)} log groups carry the created name"
    group_arn = matches[0]["logGroupArn"]
    assert re.fullmatch(rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(group)}",
                        group_arn), f"log group ARN shape: {group_arn!r}"

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-tssrc-"), tags=_MARK)["QueueUrl"]
    ctx.on_cleanup(_ignore_absent(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(url.rsplit('/', 1)[1])}",
                        queue_arn), f"queue ARN shape: {queue_arn!r}"

    role = ctx.unique_name("sim2real-xsvc-tsrole-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": k, "Value": v} for k, v in _MARK.items()])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"role ARN shape: {role_arn!r}"
    )
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": queue_arn},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [group_arn, f"{group_arn}:*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="ts-target", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_ignore_absent(lambda: iam.delete_role_policy(RoleName=role, PolicyName="ts-target"),
                                  "NoSuchEntity"))

    def request(name, timestamp):
        return {"Name": name, "RoleArn": role_arn, "Source": queue_arn, "Target": group_arn, "Tags": _MARK,
                "TargetParameters": {"CloudWatchLogsParameters": {"Timestamp": timestamp}}}

    good = ctx.unique_name("sim2real-xsvc-tsgood-")
    bad = ctx.unique_name("sim2real-xsvc-tsbad-")
    ctx.on_cleanup(lambda: _until_no_pipes(pipes, [good, bad]))
    ctx.on_cleanup(_ignore_absent(lambda: pipes.delete_pipe(Name=good), "NotFoundException"))
    for attempt in range(10):
        try:
            pipes.create_pipe(**request(good, "$.attributes.SentTimestamp"))
            break
        except ClientError as exc:
            # Until IAM propagates the new role, the pipes service cannot assume it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))

    def good_running():
        state = pipes.describe_pipe(Name=good)["CurrentState"]
        assert state not in ("CREATE_FAILED", "START_FAILED"), f"control pipe ended {state!r}"
        return state == "RUNNING"

    _poll(good_running, "the control pipe running", 300)

    ctx.on_cleanup(_ignore_absent(lambda: pipes.delete_pipe(Name=bad), "NotFoundException"))
    bad_path = "attributes.SentTimestamp"
    got = _refusal(lambda: pipes.create_pipe(**request(bad, bad_path)))
    expected = ("ValidationException", f'[ECMA 262 regex "{_JSON_PATH}" does not match input string "{bad_path}"]')
    assert got == expected, f"refusal was {got!r}, expected {expected!r}"

    code, _ = _refusal(lambda: pipes.describe_pipe(Name=bad))
    assert code == "NotFoundException", f"DescribePipe of the refused pipe answered {code!r}, not NotFoundException"
    names = {p["Name"] for page in pipes.get_paginator("list_pipes").paginate(NamePrefix="sim2real-xsvc-ts")
             for p in page["Pipes"]}
    assert good in names and bad not in names, (
        f"ListPipes shows control={good in names}, refused={bad in names}; expected only the control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
