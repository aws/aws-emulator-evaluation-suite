"""group-service-access-report-lists-services-its-own-policies-grant."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-service-access-report-lists-services-its-own-policies-grant"
GROUP = "access-advisor"
SERVICES = ["iam"]


def _doc(*actions: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": list(actions), "Resource": "*"}],
    })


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


def _start_job(iam, arn: str) -> str:
    """Start a report for ``arn``, retrying while a just-created entity is not yet visible."""
    for attempt in range(8):
        try:
            return iam.generate_service_last_accessed_details(Arn=arn)["JobId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _report(iam, arn: str, budget_s: float) -> list[dict]:
    """Generate a service-level report for ``arn`` and return every entry once it completes."""
    job = _start_job(iam, arn)
    stop = time.monotonic() + budget_s
    while True:
        page = iam.get_service_last_accessed_details(JobId=job)
        if page["JobStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > stop:
            raise AssertionError(f"report still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)
    assert page["JobStatus"] == "COMPLETED", f"report ended {page['JobStatus']!r}, not COMPLETED"
    assert page.get("JobType") == "SERVICE_LEVEL", f"default JobType was {page.get('JobType')!r}"
    entries = list(page["ServicesLastAccessed"])
    while page.get("IsTruncated"):
        page = iam.get_service_last_accessed_details(JobId=job, Marker=page["Marker"])
        entries += page["ServicesLastAccessed"]
    return entries


def _settled(iam, arn: str, want: set[str], ctx) -> list[dict]:
    """Regenerate the report until its namespaces equal ``want``; policy changes propagate."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    seen: set[str] = set()
    for attempt in range(8):
        entries = _report(iam, arn, max(30.0, min(120.0, left / 4)))
        seen = {e["ServiceNamespace"] for e in entries}
        if seen == want:
            return entries
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"report for the group listed {sorted(seen)!r}, expected {sorted(want)!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group's service access report lists exactly the services its attached and inline policies
    grant, never one a member holds only directly, with no access by any member yet recorded.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetails.html
    """
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-grpsvc-")
    label = [{"Key": "sim2real", "Value": base}]

    group_policy = iam.create_policy(
        PolicyName=f"{base}-grp", PolicyDocument=_doc("sqs:ListQueues"), Tags=label
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda p=group_policy: iam.delete_policy(PolicyArn=p), "NoSuchEntity"))
    user_policy = iam.create_policy(
        PolicyName=f"{base}-usr", PolicyDocument=_doc("dynamodb:ListTables"), Tags=label
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda p=user_policy: iam.delete_policy(PolicyArn=p), "NoSuchEntity"))

    group_name = f"{base}-g"
    group_arn = iam.create_group(GroupName=group_name)["Group"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_group(GroupName=group_name), "NoSuchEntity"))
    iam.attach_group_policy(GroupName=group_name, PolicyArn=group_policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_group_policy(GroupName=group_name, PolicyArn=group_policy),
        "NoSuchEntity",
    ))
    iam.put_group_policy(GroupName=group_name, PolicyName="inline-sns", PolicyDocument=_doc("sns:ListTopics"))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_group_policy(GroupName=group_name, PolicyName="inline-sns"), "NoSuchEntity"
    ))

    member = f"{base}-u"
    iam.create_user(UserName=member, Tags=label)
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=member), "NoSuchEntity"))
    iam.add_user_to_group(GroupName=group_name, UserName=member)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_user_from_group(GroupName=group_name, UserName=member), "NoSuchEntity"
    ))
    iam.attach_user_policy(UserName=member, PolicyArn=user_policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_user_policy(UserName=member, PolicyArn=user_policy), "NoSuchEntity"
    ))

    entries = _settled(iam, group_arn, {"sns", "sqs"}, ctx)
    for e in entries:
        ns = e["ServiceNamespace"]
        assert e.get("TotalAuthenticatedEntities") == 0, (
            f"{ns}: TotalAuthenticatedEntities {e.get('TotalAuthenticatedEntities')!r}, expected 0"
        )
        assert "LastAuthenticated" not in e and "LastAuthenticatedEntity" not in e, (
            f"{ns}: a never-used service carried last-access fields {sorted(e)!r}"
        )

    # Detaching the managed policy drops its service; the inline grant alone remains.
    iam.detach_group_policy(GroupName=group_name, PolicyArn=group_policy)
    after = _settled(iam, group_arn, {"sns"}, ctx)
    assert [e["ServiceNamespace"] for e in after] == ["sns"], (
        f"after the detach the report listed {[e['ServiceNamespace'] for e in after]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
