"""update-scheduled-query-non-role-execution-arn-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-scheduled-query-non-role-execution-arn-rejected"
GROUP = "scheduled-query-role"
SERVICES = ["iam", "logs"]

_PATTERN = (
    "arn:(?:aws|aws-cn|aws-us-gov|aws-iso-{0,1}[a-z]{0,1}):iam::([0-9]{12}):role\\/(.+)"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _body(group: str, role_arn: str, description: str) -> dict:
    return {
        "description": description,
        "queryLanguage": "CWLI",
        "queryString": "stats count(*) by bin(1h)",
        "scheduleExpression": "cron(30 4 * * ? *)",
        "logGroupIdentifiers": [group],
        "startTimeOffset": 7200,
        "executionRoleArn": role_arn,
        "state": "DISABLED",
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateScheduledQuery refuses an IAM user ARN as executionRoleArn with the role-ARN pattern
    error and changes nothing, while the same update naming a role ARN is applied.
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    group = ctx.unique_name("sim2real-xsvc-sqbad-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    role = ctx.unique_name("sim2real-xsvc-sqbad-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "logs.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-sqbad-q-")
    arn = logs.create_scheduled_query(
        name=name, tags={"sim2real": CHECK}, **_body(group, role_arn, "original")
    )["scheduledQueryArn"]
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_scheduled_query(identifier=arn), "ResourceNotFoundException")
    )

    user_arn = f"arn:aws:iam::{ctx.account}:user/{role}"
    got = _refused(
        lambda: logs.update_scheduled_query(identifier=arn, **_body(group, user_arn, "changed"))
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'executionRoleArn' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_PATTERN}",
    ), f"an IAM user ARN as execution role was answered {got!r}"

    kept = logs.get_scheduled_query(identifier=arn)
    assert (kept["executionRoleArn"] == role_arn, kept.get("description")) == (True, "original"), (
        "the refused update changed the stored query: role kept "
        f"{kept['executionRoleArn'] == role_arn}, description {kept.get('description')!r}"
    )

    # The legal neighbour: the same update with the role's ARN is applied.
    logs.update_scheduled_query(identifier=arn, **_body(group, role_arn, "changed"))
    after = logs.get_scheduled_query(identifier=arn)
    assert (after["executionRoleArn"] == role_arn, after.get("description")) == (True, "changed"), (
        "the update naming a role ARN was not applied: role kept "
        f"{after['executionRoleArn'] == role_arn}, description {after.get('description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
