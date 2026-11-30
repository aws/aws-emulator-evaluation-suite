"""create-scheduled-query-role-arn-without-role-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-scheduled-query-role-arn-without-role-name-rejected"
GROUP = "scheduled-query-role"
SERVICES = ["iam", "logs"]

_ROLE_PATTERN = (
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


def _rejection(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` fails with; if it succeeds this raises with the response."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused; it returned {out!r}")


def _request(name: str, group: str, role_arn: str) -> dict:
    return {
        "name": name,
        "queryLanguage": "CWLI",
        "queryString": "fields @timestamp | limit 1",
        "scheduleExpression": "cron(15 5 * * ? *)",
        "logGroupIdentifiers": [group],
        "startTimeOffset": 600,
        "executionRoleArn": role_arn,
        "state": "DISABLED",
        "tags": {"sim2real": CHECK},
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An executionRoleArn ending at "role/" is refused by its pattern and stores nothing, while a
    role name IAM does not hold is accepted as given: the role is not looked up at create.
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    group = ctx.unique_name("sim2real-xsvc-sqnoname-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    refused = ctx.unique_name("sim2real-xsvc-sqnoname-r-")
    # Registered first, so a wrongly accepted query is still removed.
    ctx.on_cleanup(
        _teardown(
            lambda: logs.delete_scheduled_query(identifier=refused), "ResourceNotFoundException"
        )
    )
    got = _rejection(
        lambda: logs.create_scheduled_query(
            **_request(refused, group, f"arn:aws:iam::{ctx.account}:role/")
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'executionRoleArn' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_ROLE_PATTERN}",
    ), f"a role ARN with no role name was answered {got!r}"

    code, message = _rejection(lambda: logs.get_scheduled_query(identifier=refused))
    assert (
        code == "ResourceNotFoundException"
        and message.startswith("Scheduled query with identifier ")
        and message.endswith(" not found")
        and refused in message
    ), f"reading the refused query answered {code!r}, naming it: {refused in message}"

    # The legal neighbour names a role after "role/" that IAM does not hold.
    ghost = ctx.unique_name("sim2real-xsvc-sqnoname-ghost-")
    named_arn = f"arn:aws:iam::{ctx.account}:role/{ghost}"
    code, message = _rejection(lambda: iam.get_role(RoleName=ghost))
    assert (
        code == "NoSuchEntity"
        and message.startswith("The role with name ")
        and message.endswith(" cannot be found.")
        and ghost in message
    ), f"reading the never-created role answered {code!r}, naming it: {ghost in message}"
    accepted = ctx.unique_name("sim2real-xsvc-sqnoname-a-")
    arn = logs.create_scheduled_query(**_request(accepted, group, named_arn))["scheduledQueryArn"]
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_scheduled_query(identifier=arn), "ResourceNotFoundException")
    )
    stored = logs.get_scheduled_query(identifier=arn)
    assert (stored["name"], stored["executionRoleArn"] == named_arn) == (accepted, True), (
        f"the absent-role ARN was stored as name {stored['name']!r}, "
        f"role preserved {stored['executionRoleArn'] == named_arn}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
