"""list-policies-item-agrees-with-get-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-policies-item-agrees-with-get-policy"
GROUP = "managed-policy-views"
SERVICES = ["iam"]

_SHARED = (
    "Arn", "AttachmentCount", "CreateDate", "DefaultVersionId", "IsAttachable",
    "Path", "PermissionsBoundaryUsageCount", "PolicyId", "PolicyName", "UpdateDate",
)


def _doc(action: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(iam, path: str, arn: str, **filters) -> list:
    """Every ListPolicies item under ``path`` whose Arn is ``arn``, across all pages."""
    found = []
    for page in iam.get_paginator("list_policies").paginate(
        Scope="Local", PathPrefix=path, **filters
    ):
        found.extend(p for p in page["Policies"] if p["Arn"] == arn)
    return found


def _settled(iam, path: str, arn: str, *, budget_s: float = 90.0):
    """GetPolicy and the ListPolicies item once both report one attachment and one boundary use."""
    deadline = time.monotonic() + budget_s
    while True:
        got = iam.get_policy(PolicyArn=arn)["Policy"]
        items = _listed(iam, path, arn)
        ready = (
            got.get("AttachmentCount") == 1
            and got.get("PermissionsBoundaryUsageCount") == 1
            and len(items) == 1
            and items[0].get("AttachmentCount") == 1
            and items[0].get("PermissionsBoundaryUsageCount") == 1
        )
        if ready:
            return got, items[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s GetPolicy counts were "
                f"{got.get('AttachmentCount')!r}/{got.get('PermissionsBoundaryUsageCount')!r} and "
                f"ListPolicies held {len(items)} matching item(s): {items!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A customer managed policy's ListPolicies item carries the same values GetPolicy reports for
    every member both return, including the attachment and boundary counts and the default
    version, while only GetPolicy returns its description and tags.
    """
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-lpview-")
    path = f"/{base}/"
    description = f"view parity for {base}"
    tag_set = {"team": "parity", "stage": "check"}

    arn = iam.create_policy(
        PolicyName=base, Path=path, PolicyDocument=_doc("sqs:GetQueueUrl"),
        Description=description, Tags=[{"Key": k, "Value": v} for k, v in tag_set.items()],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda a=arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))

    iam.create_policy_version(PolicyArn=arn, PolicyDocument=_doc("sqs:ListQueues"), SetAsDefault=True)
    ctx.on_cleanup(_teardown(
        lambda a=arn: iam.delete_policy_version(PolicyArn=a, VersionId="v1"), "NoSuchEntity"))

    group = f"{base}-g"
    iam.create_group(GroupName=group, Path=path)
    ctx.on_cleanup(_teardown(lambda g=group: iam.delete_group(GroupName=g), "NoSuchEntity"))
    iam.attach_group_policy(GroupName=group, PolicyArn=arn)
    ctx.on_cleanup(_teardown(
        lambda g=group, a=arn: iam.detach_group_policy(GroupName=g, PolicyArn=a), "NoSuchEntity"))

    user = f"{base}-u"
    iam.create_user(UserName=user, Path=path, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))
    iam.put_user_permissions_boundary(UserName=user, PermissionsBoundary=arn)
    ctx.on_cleanup(_teardown(
        lambda u=user: iam.delete_user_permissions_boundary(UserName=u), "NoSuchEntity"))

    got, item = _settled(iam, path, arn)

    assert got["DefaultVersionId"] == "v2", (
        f"GetPolicy DefaultVersionId is {got['DefaultVersionId']!r}, expected 'v2' after the "
        "second version was set as default"
    )
    assert got["Description"] == description, f"GetPolicy Description is {got.get('Description')!r}"
    assert got["Path"] == path, f"GetPolicy Path is {got.get('Path')!r}, expected {path!r}"
    assert got["IsAttachable"] is True, f"GetPolicy IsAttachable is {got.get('IsAttachable')!r}"
    got_tags = {t["Key"]: t["Value"] for t in got.get("Tags", [])}
    assert got_tags == tag_set, f"GetPolicy Tags are {got_tags!r}, expected {tag_set!r}"

    differing = {
        m: (item.get(m), got.get(m)) for m in _SHARED if item.get(m) != got.get(m)
    }
    assert not differing, f"ListPolicies item and GetPolicy disagree (list, get): {differing!r}"
    # A listing returns a subset of a policy's attributes: neither its tags nor its description.
    for member in ("Tags", "Description"):
        assert member not in item, f"ListPolicies item carries {member} {item[member]!r}"

    for usage in ("PermissionsPolicy", "PermissionsBoundary"):
        hits = _listed(iam, path, arn, OnlyAttached=True, PolicyUsageFilter=usage)
        assert len(hits) == 1, (
            f"ListPolicies OnlyAttached with PolicyUsageFilter={usage} returned {len(hits)} "
            "item(s) for a policy attached to a group and used as a user's boundary, expected 1"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
