"""role-access-report-ignores-boundary-and-trust-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-access-report-ignores-boundary-and-trust-policy"
GROUP = "access-reports"
SERVICES = ["iam"]


def _doc(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _iam_arn(arn, kind: str) -> None:
    """Assert ``arn`` is an IAM ARN of the given resource kind."""
    assert isinstance(arn, str) and arn.startswith("arn:aws:iam::") and f":{kind}/" in arn, (
        f"captured {kind} ARN has shape {arn!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _finished_report(ctx, iam, arn: str) -> dict:
    """Start a last-accessed job for ``arn`` and read it until it leaves IN_PROGRESS."""
    job_id = iam.generate_service_last_accessed_details(Arn=arn)["JobId"]
    assert isinstance(job_id, str) and len(job_id) == 36, f"JobId has shape {job_id!r}"
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        first = iam.get_service_last_accessed_details(JobId=job_id)
        if first["JobStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"job for the role still IN_PROGRESS after {cap:.0f}s")
        time.sleep(2)
    entries = list(first["ServicesLastAccessed"])
    page = first
    while page.get("IsTruncated"):
        page = iam.get_service_last_accessed_details(JobId=job_id, Marker=page["Marker"])
        entries.extend(page["ServicesLastAccessed"])
    return {"status": first["JobStatus"], "entries": entries}


def _report_until(ctx, iam, arn: str, want: set[str]) -> dict:
    """Regenerate the report until its namespaces equal ``want``; policy writes reach it late."""
    report = {}
    for attempt in range(6):
        report = _finished_report(ctx, iam, arn)
        names = {e["ServiceNamespace"] for e in report["entries"]}
        if report["status"] == "COMPLETED" and names == want:
            return report
        time.sleep(min(2 ** attempt, 10))
    got = sorted(e["ServiceNamespace"] for e in report["entries"])
    raise AssertionError(
        f"role report never listed exactly {sorted(want)!r}; last status "
        f"{report.get('status')!r} with namespaces {got!r}"
    )


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A role's last-accessed report lists exactly the services its inline and managed policies allow:
    its permissions boundary and trust policy add nothing, a Deny-only service is absent, and
    detaching the managed policy drops its service from the next report.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GenerateServiceLastAccessedDetails.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html
    """
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    boundary_name = ctx.unique_name("sim2real-bnd-")
    boundary_arn = iam.create_policy(
        PolicyName=boundary_name,
        PolicyDocument=_doc({"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}),
        Tags=tag,
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda a=boundary_arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
    _iam_arn(boundary_arn, "policy")

    granted_name = ctx.unique_name("sim2real-sns-")
    granted_arn = iam.create_policy(
        PolicyName=granted_name,
        PolicyDocument=_doc({"Effect": "Allow", "Action": "sns:ListTopics", "Resource": "*"}),
        Tags=tag,
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda a=granted_arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
    _iam_arn(granted_arn, "policy")

    role_name = ctx.unique_name("sim2real-rar-")
    trust = _doc({
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    })
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=trust,
        PermissionsBoundary=boundary_arn,
        Tags=tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    _iam_arn(role_arn, "role")

    inline_name = "queue-lookup"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=inline_name,
        PolicyDocument=_doc(
            {"Effect": "Allow", "Action": "sqs:GetQueueUrl", "Resource": "*"},
            {"Effect": "Deny", "Action": "dynamodb:*", "Resource": "*"},
        ),
    )
    ctx.on_cleanup(_teardown(
        lambda n=role_name, p=inline_name: iam.delete_role_policy(RoleName=n, PolicyName=p),
        "NoSuchEntity",
    ))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=granted_arn)
    ctx.on_cleanup(_teardown(
        lambda n=role_name, a=granted_arn: iam.detach_role_policy(RoleName=n, PolicyArn=a),
        "NoSuchEntity",
    ))

    both = _report_until(ctx, iam, role_arn, {"sns", "sqs"})
    order = [e["ServiceNamespace"] for e in both["entries"]]
    assert order == sorted(order), f"report entries are not sorted by namespace: {order!r}"
    for entry in both["entries"]:
        assert entry["TotalAuthenticatedEntities"] == 0, (
            f"{entry['ServiceNamespace']!r} counts {entry['TotalAuthenticatedEntities']!r} "
            "authenticated entities for a role nobody has assumed, expected 0"
        )
        assert "LastAuthenticated" not in entry, (
            f"{entry['ServiceNamespace']!r} carries LastAuthenticated "
            f"{entry.get('LastAuthenticated')!r} for a role never used"
        )

    iam.detach_role_policy(RoleName=role_name, PolicyArn=granted_arn)

    inline_only = _report_until(ctx, iam, role_arn, {"sqs"})
    assert [e["ServiceNamespace"] for e in inline_only["entries"]] == ["sqs"], (
        f"after the detach the report lists {inline_only['entries']!r}, expected sqs alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
