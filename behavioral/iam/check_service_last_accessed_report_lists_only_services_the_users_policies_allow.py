"""service-last-accessed-report-lists-only-services-the-users-policies-allow."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-last-accessed-report-lists-only-services-the-users-policies-allow"
GROUP = "access_reports"
SERVICES = ["iam"]


def _drop(undo, *absent: str):
    """Cleanup running ``undo()``; only the listed not-found codes are swallowed."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _do


def _statements(*stmts: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(stmts)})


def _cap(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _finished(ctx, iam, job_id: str) -> dict:
    """GetServiceLastAccessedDetails once the job leaves IN_PROGRESS; raises at the bound."""
    deadline = time.monotonic() + _cap(ctx, 120)
    pause = 1.0
    while True:
        report = iam.get_service_last_accessed_details(JobId=job_id)
        if report["JobStatus"] != "IN_PROGRESS":
            return report
        if time.monotonic() >= deadline:
            raise AssertionError(f"job still IN_PROGRESS at the bound: {report!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _namespaces(report: dict) -> list:
    return [s["ServiceNamespace"] for s in report["ServicesLastAccessed"]]


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A finished last-accessed job is COMPLETED and lists, sorted by namespace, exactly the
    services the user's permissions policies allow (a Deny-only service is absent), each never
    accessed; granting another service puts it in the next report.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetails.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-slad-")
    user_arn = f"arn:aws:iam::{ctx.account}:user/{user}"
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_drop(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))

    iam.put_user_policy(UserName=user, PolicyName="queues-and-topics", PolicyDocument=_statements(
        {"Effect": "Allow", "Action": ["sqs:ListQueues", "sns:ListTopics"], "Resource": "*"},
        {"Effect": "Deny", "Action": "dynamodb:*", "Resource": "*"},
    ))
    ctx.on_cleanup(_drop(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="queues-and-topics"),
        "NoSuchEntity",
    ))

    first_job = iam.generate_service_last_accessed_details(Arn=user_arn)["JobId"]
    first = _finished(ctx, iam, first_job)
    assert first["JobStatus"] == "COMPLETED", f"the first job ended {first['JobStatus']!r}: {first!r}"
    assert first["JobCompletionDate"] >= first["JobCreationDate"], (
        f"completion {first['JobCompletionDate']!r} precedes creation {first['JobCreationDate']!r}"
    )
    assert _namespaces(first) == ["sns", "sqs"], (
        f"the first report lists {_namespaces(first)!r}, expected ['sns', 'sqs']"
    )
    untouched = [
        (s["ServiceNamespace"], s.get("TotalAuthenticatedEntities"), s.get("LastAuthenticated"))
        for s in first["ServicesLastAccessed"]
    ]
    assert untouched == [("sns", 0, None), ("sqs", 0, None)], (
        f"a user that never signed a request reads as {untouched!r}"
    )

    iam.put_user_policy(UserName=user, PolicyName="keys", PolicyDocument=_statements(
        {"Effect": "Allow", "Action": "kms:ListKeys", "Resource": "*"},
    ))
    ctx.on_cleanup(_drop(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="keys"), "NoSuchEntity"
    ))

    # A just-saved policy reaches the report generator after a short propagation; regenerate a
    # few times at most, each job polled to its end.
    widened = None
    for _ in range(4):
        job = iam.generate_service_last_accessed_details(Arn=user_arn)["JobId"]
        widened = _finished(ctx, iam, job)
        assert widened["JobStatus"] == "COMPLETED", f"a later job ended {widened!r}"
        if "kms" in _namespaces(widened):
            break
        time.sleep(2.0)
    assert _namespaces(widened) == ["kms", "sns", "sqs"], (
        f"after granting kms the report lists {_namespaces(widened)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
