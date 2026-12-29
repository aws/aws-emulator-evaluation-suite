"""user-last-accessed-entities-name-only-that-user."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-last-accessed-entities-name-only-that-user"
GROUP = "last-accessed"
SERVICES = ["iam"]


def _gone_ok(call):
    """Teardown running ``call``, where only NoSuchEntity means it was already removed."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return go


def _finished_job(ctx, iam, arn: str) -> str:
    """Start a service last-accessed job for ``arn``; return its JobId once COMPLETED."""
    job_id = iam.generate_service_last_accessed_details(Arn=arn)["JobId"]
    assert isinstance(job_id, str) and job_id, f"GenerateServiceLastAccessedDetails returned JobId {job_id!r}"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left / 5))
    deadline = time.monotonic() + budget
    while True:
        status = iam.get_service_last_accessed_details(JobId=job_id)["JobStatus"]
        if status != "IN_PROGRESS":
            assert status == "COMPLETED", f"the job for a {arn.split(':')[-1].split('/')[0]} ended {status!r}"
            return job_id
        if time.monotonic() > deadline:
            raise AssertionError(f"a last-accessed job was still IN_PROGRESS after {budget:.0f}s")
        time.sleep(2)


def _sqs_entities(iam, job_id: str) -> list:
    """Every (Arn, Type) the job lists for sqs, across pages, in response order."""
    entities, marker = [], None
    while True:
        kwargs = {"JobId": job_id, "ServiceNamespace": "sqs"}
        if marker:
            kwargs["Marker"] = marker
        page = iam.get_service_last_accessed_details_with_entities(**kwargs)
        assert page["JobStatus"] == "COMPLETED", f"the entity read reported {page['JobStatus']!r}"
        entities.extend((d["EntityInfo"]["Arn"], d["EntityInfo"]["Type"]) for d in page["EntityDetailsList"])
        if not page.get("IsTruncated"):
            return entities
        marker = page["Marker"]


def _await_membership(ctx, iam, user_arn: str, policy_name: str) -> None:
    """Wait until the user's sqs grants name the group policy: membership reaches readers eventually."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(5.0, min(90.0, left / 5))
    deadline = time.monotonic() + budget
    while True:
        entries = iam.list_policies_granting_service_access(
            Arn=user_arn, ServiceNamespaces=["sqs"])["PoliciesGrantingServiceAccess"]
        if any(p["PolicyName"] == policy_name for e in entries for p in e["Policies"]):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget:.0f}s a member's sqs grants still lacked the group policy")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two users get sqs from one group policy: the group's report lists both users for sqs, while
    each user's own report lists only that user.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetailsWithEntities.html
    """
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real-slau-")
    group = f"{stem}-team"
    iam.create_group(GroupName=group)
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_group(GroupName=group)))
    group_arn = iam.get_group(GroupName=group)["Group"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:group/{re.escape(group)}", group_arn), (
        f"GetGroup returned ARN {group_arn!r} for group {group!r}"
    )
    grant = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:ListQueues", "Resource": "*"}],
    })
    iam.put_group_policy(GroupName=group, PolicyName=f"{stem}-sqs", PolicyDocument=grant)
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_group_policy(GroupName=group, PolicyName=f"{stem}-sqs")))

    members = {}
    for who in ("first", "second"):
        name = f"{stem}-{who}"
        members[who] = iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": stem}])["User"]["Arn"]
        ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_user(UserName=n)))
        assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:user/{re.escape(name)}", members[who]), (
            f"CreateUser returned ARN {members[who]!r} for user {name!r}"
        )
        iam.add_user_to_group(GroupName=group, UserName=name)
        ctx.on_cleanup(_gone_ok(lambda n=name: iam.remove_user_from_group(GroupName=group, UserName=n)))

    for arn in members.values():
        _await_membership(ctx, iam, arn, f"{stem}-sqs")
    both = sorted((arn, "USER") for arn in members.values())
    team = sorted(_sqs_entities(iam, _finished_job(ctx, iam, group_arn)))
    assert team == both, (
        f"the group's report listed {len(team)} sqs entities of types {[t for _, t in team]!r}; "
        f"expected its two member users"
    )

    for who, other in (("first", "second"), ("second", "first")):
        own = _sqs_entities(iam, _finished_job(ctx, iam, members[who]))
        assert own == [(members[who], "USER")], (
            f"the {who} user's report listed {len(own)} sqs entities of types {[t for _, t in own]!r}, "
            f"the {other} user among them: {any(a == members[other] for a, _ in own)}; expected only itself"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
