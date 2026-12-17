"""group-last-accessed-report-lists-only-group-members."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-last-accessed-report-lists-only-group-members"
GROUP = "last-accessed"
SERVICES = ["iam"]

_S3_LIST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["s3:ListAllMyBuckets"], "Resource": ["*"]}],
})


def _quietly_gone(undo):
    """Teardown running ``undo()``; only NoSuchEntity counts as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return call


def _completed_job(iam, arn, budget_s):
    """Start a last-accessed job for ``arn`` and return its id once it reports COMPLETED."""
    job_id = iam.generate_service_last_accessed_details(Arn=arn)["JobId"]
    stop = time.monotonic() + budget_s
    while True:
        state = iam.get_service_last_accessed_details(JobId=job_id)["JobStatus"]
        if state != "IN_PROGRESS":
            assert state == "COMPLETED", f"job for the group ended {state!r}, expected 'COMPLETED'"
            return job_id
        if time.monotonic() > stop:
            raise AssertionError(f"job for the group still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group's s3 last-accessed report lists exactly the group's member users, not a user
    outside the group that holds the same managed policy directly.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetailsWithEntities.html
    """
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-grpacc-")
    label = [{"Key": "sim2real", "Value": base}]

    policy = iam.create_policy(PolicyName=base, PolicyDocument=_S3_LIST, Tags=label)["Policy"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda p=policy: iam.delete_policy(PolicyArn=p)))

    group_arn = iam.create_group(GroupName=base)["Group"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda g=base: iam.delete_group(GroupName=g)))
    iam.attach_group_policy(GroupName=base, PolicyArn=policy)
    ctx.on_cleanup(_quietly_gone(lambda g=base: iam.detach_group_policy(GroupName=g, PolicyArn=policy)))

    users = {}
    for who in ("m1", "m2", "out"):
        name = f"{base}-{who}"
        users[who] = iam.create_user(UserName=name, Tags=label)["User"]["Arn"]
        ctx.on_cleanup(_quietly_gone(lambda n=name: iam.delete_user(UserName=n)))
        if who == "out":
            iam.attach_user_policy(UserName=name, PolicyArn=policy)
            ctx.on_cleanup(_quietly_gone(lambda n=name: iam.detach_user_policy(UserName=n, PolicyArn=policy)))
        else:
            iam.add_user_to_group(GroupName=base, UserName=name)
            ctx.on_cleanup(_quietly_gone(lambda n=name: iam.remove_user_from_group(GroupName=base, UserName=n)))

    job_id = _completed_job(iam, group_arn, min(120.0, (ctx.time_left() or 900.0) / 3))
    listed, marker = [], None
    while True:
        args = {"JobId": job_id, "ServiceNamespace": "s3", **({"Marker": marker} if marker else {})}
        page = iam.get_service_last_accessed_details_with_entities(**args)
        listed += [(d["EntityInfo"]["Arn"], d["EntityInfo"]["Type"]) for d in page["EntityDetailsList"]]
        if not page.get("IsTruncated"):
            break
        marker = page["Marker"]

    want = sorted([(users["m1"], "USER"), (users["m2"], "USER")])
    assert sorted(listed) == want, (
        f"group report named {len(listed)} s3 entit(ies) of types {sorted(t for _, t in listed)!r}; "
        f"expected the 2 member users only (outside user listed: {any(a == users['out'] for a, _ in listed)})"
    )

    ungranted = iam.get_service_last_accessed_details_with_entities(JobId=job_id, ServiceNamespace="sqs")
    assert ungranted["EntityDetailsList"] == [], (
        f"a namespace the group's policy never grants listed {len(ungranted['EntityDetailsList'])} entit(ies)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
