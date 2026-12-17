"""send-command-service-role-not-trusting-ssm-rejected-invalid-role."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-service-role-not-trusting-ssm-rejected-invalid-role"
GROUP = "run-command-service-role"
SERVICES = ["ssm"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trust(principal: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    })


def _publisher_role(ctx, iam, topic_arn: str, principal: str) -> tuple[str, str]:
    """A role trusting ``principal`` whose inline policy may publish to the check's topic."""
    name = ctx.unique_name("sim2real-rcrole-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(principal), Tags=_TAGS)[
        "Role"
    ]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="topic-publish",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
        }),
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="topic-publish"),
            "NoSuchEntity",
        )
    )
    return name, arn


def _answer(fn):
    """The accepted command id, or the (code, message) of the refusal."""
    try:
        return fn()["Command"]["CommandId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _until_accepted(fn):
    """Sends until the role is usable: a new or re-trusted role reads as InvalidRole at first."""
    got = None
    for attempt in range(8):
        got = _answer(fn)
        if isinstance(got, str):
            return got
        time.sleep(2 ** min(attempt, 4))
    raise AssertionError(f"the request was still refused after IAM propagation: {got!r}")


def _command_ids(ssm, document: str) -> set:
    ids, token = set(), None
    while True:
        page = ssm.list_commands(
            Filters=[{"key": "DocumentName", "value": document}],
            **({"NextToken": token} if token else {}),
        )
        ids |= {c["CommandId"] for c in page["Commands"]}
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SendCommand refuses a notification ServiceRoleArn whose trust policy omits
    ssm.amazonaws.com with InvalidRole, and accepts the same role once it trusts that principal.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-sns-notifications.html
    """
    ssm, iam, sns = ctx.client("ssm"), ctx.client("iam"), ctx.client("sns")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-rcnotes-"), Tags=_TAGS)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    _, trusted_arn = _publisher_role(ctx, iam, topic_arn, "ssm.amazonaws.com")
    other_name, other_arn = _publisher_role(ctx, iam, topic_arn, "lambda.amazonaws.com")

    document = ctx.unique_name("sim2real-rcdoc-")
    ssm.create_document(
        Name=document,
        DocumentType="Command",
        DocumentFormat="JSON",
        Content=json.dumps({
            "schemaVersion": "2.2",
            "description": "Echoes a fixed word.",
            "mainSteps": [
                {"action": "aws:runShellScript", "name": "say", "inputs": {"runCommand": ["echo ok"]}}
            ],
        }),
        Tags=_TAGS,
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=document), "InvalidDocument"))
    # A tag no instance carries: the command resolves to no node and runs nowhere.
    selector = ctx.unique_name("sim2real-rcsel-")

    def send(role_arn: str):
        return ssm.send_command(
            DocumentName=document,
            Targets=[{"Key": f"tag:{selector}", "Values": [selector]}],
            ServiceRoleArn=role_arn,
            NotificationConfig={
                "NotificationArn": topic_arn,
                "NotificationEvents": ["All"],
                "NotificationType": "Command",
            },
        )

    control = _until_accepted(lambda: send(trusted_arn))

    refused = _answer(lambda: send(other_arn))
    assert refused == ("InvalidRole", "ServiceRoleArn is not valid"), (
        f"a role trusting only lambda.amazonaws.com was answered {refused!r}"
    )

    iam.update_assume_role_policy(RoleName=other_name, PolicyDocument=_trust("ssm.amazonaws.com"))
    restored = _until_accepted(lambda: send(other_arn))

    deadline = time.monotonic() + 60
    while True:
        listed = _command_ids(ssm, document)
        if listed == {control, restored} or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == {control, restored}, (
        f"ListCommands for the document holds {len(listed)} command(s); expected exactly the two "
        f"accepted ones (both present: {control in listed and restored in listed})"
    )

    for command_id in (control, restored):
        deadline = time.monotonic() + 120
        while True:
            status = ssm.list_commands(CommandId=command_id)["Commands"][0]["Status"]
            if status not in ("Pending", "InProgress", "Cancelling"):
                break
            assert time.monotonic() < deadline, f"a nodeless command was still {status!r}"
            time.sleep(2)
        assert status == "Success", f"a command that matched no node ended {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
