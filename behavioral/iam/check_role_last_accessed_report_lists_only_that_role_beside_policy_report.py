"""role-last-accessed-report-lists-only-that-role-beside-policy-report."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-last-accessed-report-lists-only-that-role-beside-policy-report"
GROUP = "last-accessed"
SERVICES = ["iam"]

_LIST_BUCKETS = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
})


def _gone_on(undo, *codes):
    """A teardown calling ``undo()`` that treats only ``codes`` as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _report(iam, arn, budget_s):
    """Generate the last-accessed report for ``arn`` and read it until the job COMPLETED."""
    job = iam.generate_service_last_accessed_details(Arn=arn)["JobId"]
    deadline = time.monotonic() + budget_s
    while True:
        status = iam.get_service_last_accessed_details(JobId=job)["JobStatus"]
        if status in ("COMPLETED", "FAILED"):
            assert status == "COMPLETED", f"last-accessed job ended {status!r}, expected 'COMPLETED'"
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"last-accessed job still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _s3_entities(iam, job):
    """Every (Arn, Type) the job's s3 entity list names, across pages."""
    found, marker = [], None
    while True:
        kwargs = {"JobId": job, "ServiceNamespace": "s3"}
        if marker:
            kwargs["Marker"] = marker
        page = iam.get_service_last_accessed_details_with_entities(**kwargs)
        assert page["JobStatus"] == "COMPLETED", f"entity read answered {page['JobStatus']!r}"
        found += [(e["EntityInfo"]["Arn"], e["EntityInfo"]["Type"]) for e in page["EntityDetailsList"]]
        if not page.get("IsTruncated"):
            return found
        marker = page["Marker"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With one managed policy on two roles, each role's last-accessed report lists only that
    role for s3, while the policy's report lists both roles.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed-view-data.html
    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetailsWithEntities.html
    """
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real-lastacc-")
    tag = [{"Key": "sim2real", "Value": stem}]
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    })

    policy_arn = iam.create_policy(PolicyName=stem, PolicyDocument=_LIST_BUCKETS, Tags=tag)["Policy"]["Arn"]
    ctx.on_cleanup(_gone_on(lambda p=policy_arn: iam.delete_policy(PolicyArn=p), "NoSuchEntity"))

    roles = {}
    for side in ("a", "b"):
        name = f"{stem}-{side}"
        roles[side] = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust, Tags=tag)["Role"]["Arn"]
        ctx.on_cleanup(_gone_on(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
        iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
        ctx.on_cleanup(_gone_on(
            lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=policy_arn), "NoSuchEntity"))

    budget = min(120.0, (ctx.time_left() or 900.0) / 4)
    policy_entities = _s3_entities(iam, _report(iam, policy_arn, budget))
    assert sorted(policy_entities) == sorted([(roles["a"], "ROLE"), (roles["b"], "ROLE")]), (
        f"the policy report's s3 entities were {len(policy_entities)} entries "
        f"{[t for _, t in policy_entities]!r}, expected exactly the two roles it is attached to"
    )

    for side, other in (("a", "b"), ("b", "a")):
        listed = _s3_entities(iam, _report(iam, roles[side], budget))
        assert listed == [(roles[side], "ROLE")], (
            f"role {side}'s report listed {len(listed)} s3 entit(ies), types {[t for _, t in listed]!r}; "
            f"expected only role {side} itself (role {other} listed: {any(a == roles[other] for a, _ in listed)})"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
