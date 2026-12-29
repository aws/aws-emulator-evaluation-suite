"""group-access-report-lists-only-group-policy-services."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-access-report-lists-only-group-policy-services"
GROUP = "access-reports"
SERVICES = ["iam"]


def _allow(action: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
    })


def _iam_arn(arn, kind: str) -> None:
    """Assert ``arn`` is an IAM ARN of the given resource kind."""
    assert isinstance(arn, str) and arn.startswith("arn:aws:iam::") and f":{kind}/" in arn, (
        f"captured {kind} ARN has shape {arn!r}"
    )


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _namespaces(ctx, iam, arn: str) -> tuple[str, list[dict]]:
    """One finished last-accessed report for ``arn``: its status and every service entry."""
    job = iam.generate_service_last_accessed_details(Arn=arn)["JobId"]
    assert isinstance(job, str) and len(job) == 36, f"JobId has shape {job!r}"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    stop_at = time.monotonic() + budget
    while True:
        head = iam.get_service_last_accessed_details(JobId=job)
        if head["JobStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > stop_at:
            raise AssertionError(f"report job did not finish within {budget:.0f}s")
        time.sleep(2)
    rows = list(head["ServicesLastAccessed"])
    page = head
    while page.get("IsTruncated"):
        page = iam.get_service_last_accessed_details(JobId=job, Marker=page["Marker"])
        rows.extend(page["ServicesLastAccessed"])
    return head["JobStatus"], rows


def _converged(ctx, iam, arn: str, label: str, expected: set[str]) -> list[dict]:
    """Regenerate until the report lists exactly ``expected``; IAM writes reach reports late."""
    status, rows = "", []
    for n in range(6):
        status, rows = _namespaces(ctx, iam, arn)
        if status == "COMPLETED" and {r["ServiceNamespace"] for r in rows} == expected:
            return rows
        time.sleep(min(2 ** n, 10))
    seen = sorted(r["ServiceNamespace"] for r in rows)
    raise AssertionError(
        f"{label} report: expected namespaces {sorted(expected)!r}, last job {status!r} listed {seen!r}"
    )


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group's last-accessed report lists only what the group's own policies allow, never a member's
    own policy; the member's report adds the group's services while it belongs, and drops them
    once removed, while the group's report keeps them.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetails.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html
    """
    iam = ctx.client("iam")
    label = [{"Key": "sim2real", "Value": CHECK}]

    managed_arn = iam.create_policy(
        PolicyName=ctx.unique_name("sim2real-gsq-"),
        PolicyDocument=_allow("sqs:GetQueueUrl"),
        Tags=label,
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda a=managed_arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
    _iam_arn(managed_arn, "policy")

    group = ctx.unique_name("sim2real-grp-")
    group_arn = iam.create_group(GroupName=group)["Group"]["Arn"]
    ctx.on_cleanup(_teardown(lambda g=group: iam.delete_group(GroupName=g), "NoSuchEntity"))
    _iam_arn(group_arn, "group")

    iam.put_group_policy(GroupName=group, PolicyName="topics", PolicyDocument=_allow("sns:ListTopics"))
    ctx.on_cleanup(_teardown(
        lambda g=group: iam.delete_group_policy(GroupName=g, PolicyName="topics"), "NoSuchEntity"
    ))
    iam.attach_group_policy(GroupName=group, PolicyArn=managed_arn)
    ctx.on_cleanup(_teardown(
        lambda g=group, a=managed_arn: iam.detach_group_policy(GroupName=g, PolicyArn=a),
        "NoSuchEntity",
    ))

    member = ctx.unique_name("sim2real-mbr-")
    member_arn = iam.create_user(UserName=member, Tags=label)["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda u=member: iam.delete_user(UserName=u), "NoSuchEntity"))
    _iam_arn(member_arn, "user")
    iam.put_user_policy(UserName=member, PolicyName="tables", PolicyDocument=_allow("dynamodb:ListTables"))
    ctx.on_cleanup(_teardown(
        lambda u=member: iam.delete_user_policy(UserName=u, PolicyName="tables"), "NoSuchEntity"
    ))
    iam.add_user_to_group(GroupName=group, UserName=member)
    ctx.on_cleanup(_teardown(
        lambda g=group, u=member: iam.remove_user_from_group(GroupName=g, UserName=u),
        "NoSuchEntity",
    ))

    group_rows = _converged(ctx, iam, group_arn, "group", {"sns", "sqs"})
    for row in group_rows:
        assert row["TotalAuthenticatedEntities"] == 0, (
            f"group report counts {row['TotalAuthenticatedEntities']!r} members as having used "
            f"{row['ServiceNamespace']!r}; no member has signed in, expected 0"
        )
        assert "LastAuthenticatedEntity" not in row, (
            f"group report names a last-accessing member for {row['ServiceNamespace']!r}: "
            f"{row.get('LastAuthenticatedEntity')!r}"
        )

    _converged(ctx, iam, member_arn, "member", {"dynamodb", "sns", "sqs"})

    iam.remove_user_from_group(GroupName=group, UserName=member)

    _converged(ctx, iam, member_arn, "removed member", {"dynamodb"})
    _converged(ctx, iam, group_arn, "emptied group", {"sns", "sqs"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
