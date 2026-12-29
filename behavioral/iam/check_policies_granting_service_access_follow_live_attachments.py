"""policies-granting-service-access-follow-live-attachments."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policies-granting-service-access-follow-live-attachments"
GROUP = "access-advisor"
SERVICES = ["iam"]


def _doc(action: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _grants(iam, arn: str) -> dict:
    """{namespace: sorted (PolicyType, PolicyName, EntityType, EntityName, PolicyArn)} for sqs, sns."""
    out: dict = {}
    marker = None
    while True:
        kw = {"Marker": marker} if marker else {}
        page = iam.list_policies_granting_service_access(
            Arn=arn, ServiceNamespaces=["sqs", "sns"], **kw)
        for entry in page["PoliciesGrantingServiceAccess"]:
            rows = out.setdefault(entry["ServiceNamespace"], [])
            for p in entry["Policies"]:
                rows.append((p["PolicyType"], p["PolicyName"], p.get("EntityType"),
                             p.get("EntityName"), p.get("PolicyArn")))
        if not page.get("IsTruncated"):
            break
        marker = page["Marker"]
    return {k: sorted(v, key=repr) for k, v in out.items()}


def _until(ctx, iam, arn: str, want: dict) -> dict:
    """Re-list until the grants equal ``want``; IAM attachment changes propagate eventually."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        got = _grants(iam, arn)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"grants for the identity read {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPoliciesGrantingServiceAccess answers from the identity's current policies with no
    report generated: a user's list follows inline, group and managed attachments as they change,
    a group's list holds only its own policies, and a permissions boundary is never listed.
    """
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    user = ctx.unique_name("sim2real-lpu-")
    group = ctx.unique_name("sim2real-lpg-")
    managed_name = ctx.unique_name("sim2real-lpm-")
    boundary_name = ctx.unique_name("sim2real-lpb-")
    inline_name = "queue-reader"

    managed_arn = iam.create_policy(
        PolicyName=managed_name, PolicyDocument=_doc("sqs:GetQueueUrl"), Tags=tag)["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda a=managed_arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
    boundary_arn = iam.create_policy(
        PolicyName=boundary_name, PolicyDocument=_doc("sqs:*"), Tags=tag)["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda a=boundary_arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))

    user_arn = iam.create_user(UserName=user, PermissionsBoundary=boundary_arn, Tags=tag)[
        "User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=user: iam.delete_user(UserName=n), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(
        lambda n=user: iam.delete_user_permissions_boundary(UserName=n), "NoSuchEntity"))
    group_arn = iam.create_group(GroupName=group)["Group"]["Arn"]
    ctx.on_cleanup(_teardown(lambda g=group: iam.delete_group(GroupName=g), "NoSuchEntity"))

    iam.add_user_to_group(GroupName=group, UserName=user)
    ctx.on_cleanup(_teardown(
        lambda g=group, u=user: iam.remove_user_from_group(GroupName=g, UserName=u), "NoSuchEntity"))
    iam.attach_group_policy(GroupName=group, PolicyArn=managed_arn)
    ctx.on_cleanup(_teardown(
        lambda g=group, a=managed_arn: iam.detach_group_policy(GroupName=g, PolicyArn=a),
        "NoSuchEntity"))
    iam.put_user_policy(UserName=user, PolicyName=inline_name, PolicyDocument=_doc("sqs:SendMessage"))
    ctx.on_cleanup(_teardown(
        lambda u=user: iam.delete_user_policy(UserName=u, PolicyName=inline_name), "NoSuchEntity"))

    for kind, name, arn in (("policy", managed_name, managed_arn), ("user", user, user_arn),
                            ("group", group, group_arn)):
        assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:{kind}/{re.escape(name)}", arn), (
            f"the {kind} ARN has an unexpected form: {arn!r}"
        )

    group_managed = ("MANAGED", managed_name, None, None, managed_arn)
    user_inline = ("INLINE", inline_name, "USER", user, None)
    _until(ctx, iam, user_arn, {"sqs": sorted([group_managed, user_inline], key=repr), "sns": []})
    _until(ctx, iam, group_arn, {"sqs": [group_managed], "sns": []})

    group_inline_name = "topic-publisher"
    iam.put_group_policy(GroupName=group, PolicyName=group_inline_name,
                         PolicyDocument=_doc("sns:Publish"))
    ctx.on_cleanup(_teardown(
        lambda g=group: iam.delete_group_policy(GroupName=g, PolicyName=group_inline_name),
        "NoSuchEntity"))
    group_inline = ("INLINE", group_inline_name, "GROUP", group, None)
    _until(ctx, iam, user_arn, {"sqs": sorted([group_managed, user_inline], key=repr),
                                "sns": [group_inline]})

    # Leaving the group and dropping the inline policy empties the user's list at once,
    # with no report regenerated in between.
    iam.remove_user_from_group(GroupName=group, UserName=user)
    iam.delete_user_policy(UserName=user, PolicyName=inline_name)
    _until(ctx, iam, user_arn, {"sqs": [], "sns": []})
    _until(ctx, iam, group_arn, {"sqs": [group_managed], "sns": [group_inline]})

    iam.attach_user_policy(UserName=user, PolicyArn=managed_arn)
    ctx.on_cleanup(_teardown(
        lambda u=user, a=managed_arn: iam.detach_user_policy(UserName=u, PolicyArn=a),
        "NoSuchEntity"))
    # The boundary also allows sqs, yet only the attached permissions policy is listed.
    _until(ctx, iam, user_arn, {"sqs": [group_managed], "sns": []})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
