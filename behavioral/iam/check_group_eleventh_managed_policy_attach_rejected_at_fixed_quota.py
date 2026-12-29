"""group-eleventh-managed-policy-attach-rejected-at-fixed-quota."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-eleventh-managed-policy-attach-rejected-at-fixed-quota"
GROUP = "quotas"
SERVICES = ["iam"]

GROUP_POLICY_CAP = 10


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


def _refusal(fn):
    """``(code, message)`` of a refused call; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _attached(iam, group):
    arns = set()
    for page in iam.get_paginator("list_attached_group_policies").paginate(GroupName=group):
        arns.update(p["PolicyArn"] for p in page["AttachedPolicies"])
    return arns


def _attached_settles(ctx, iam, group, want):
    """Poll the group's attachments until they equal ``want``; raise with the last read if not."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90)))
    seen = _attached(iam, group)
    while seen != want:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"group attachments never settled: {len(seen)} attached, "
                f"{len(want - seen)} expected missing, {len(seen - want)} unexpected"
            )
        time.sleep(2)
        seen = _attached(iam, group)
    return seen


def _document(n):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": f"Slot{n}",
                    "Effect": "Deny",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::sim2real-unused-{n}/*",
                }
            ],
        }
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group holds at most 10 managed policies, a fixed quota: the 11th attach is refused
    LimitExceeded and leaves the 10 in place, and once one is detached the same attach succeeds.

    Reference: https://docs.aws.amazon.com/general/latest/gr/iam-service.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
    """
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-behav-grpcap-")
    path = f"/{group}/"

    iam.create_group(GroupName=group, Path=path)
    ctx.on_cleanup(_teardown(lambda g=group: iam.delete_group(GroupName=g), "NoSuchEntity"))

    arns = []
    for n in range(GROUP_POLICY_CAP + 1):
        pname = f"{group}-p{n}"
        arn = iam.create_policy(
            PolicyName=pname,
            Path=path,
            PolicyDocument=_document(n),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Policy"]["Arn"]
        ctx.on_cleanup(_teardown(lambda a=arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
        assert arn == f"arn:aws:iam::{ctx.account}:policy{path}{pname}", (
            f"CreatePolicy returned ARN {arn!r}, not one built from the account, path and name"
        )
        arns.append(arn)

    within, extra = arns[:GROUP_POLICY_CAP], arns[GROUP_POLICY_CAP]
    for arn in within:
        iam.attach_group_policy(GroupName=group, PolicyArn=arn)
        ctx.on_cleanup(
            _teardown(lambda a=arn: iam.detach_group_policy(GroupName=group, PolicyArn=a),
                      "NoSuchEntity")
        )
    _attached_settles(ctx, iam, group, set(within))

    # Registered before the refused call so an accepted attach is still undone.
    ctx.on_cleanup(
        _teardown(lambda a=extra: iam.detach_group_policy(GroupName=group, PolicyArn=a),
                  "NoSuchEntity")
    )
    code, message = _refusal(lambda: iam.attach_group_policy(GroupName=group, PolicyArn=extra))
    assert code == "LimitExceeded", f"the 11th managed policy attach answered {code!r}"
    expected = f"Cannot exceed quota for PoliciesPerGroup: {GROUP_POLICY_CAP}"
    assert message == expected, f"LimitExceeded message was {message!r}, expected {expected!r}"

    held = _attached(iam, group)
    assert extra not in held, "the refused policy is listed as attached to the group"
    assert held == set(within), (
        f"the refusal changed the group's attachments: {len(held)} attached, "
        f"{len(set(within) - held)} of the original 10 missing"
    )

    entities = iam.list_entities_for_policy(PolicyArn=extra, EntityFilter="Group")
    assert entities["PolicyGroups"] == [], (
        f"the refused policy names groups it was never attached to: {entities['PolicyGroups']!r}"
    )

    iam.detach_group_policy(GroupName=group, PolicyArn=within[0])
    _attached_settles(ctx, iam, group, set(within[1:]))

    iam.attach_group_policy(GroupName=group, PolicyArn=extra)
    final = _attached_settles(ctx, iam, group, set(within[1:]) | {extra})
    assert len(final) == GROUP_POLICY_CAP, f"{len(final)} policies attached after the swap"

    deadline = time.monotonic() + 60.0
    names = []
    while names != [group] and time.monotonic() < deadline:
        page = iam.list_entities_for_policy(PolicyArn=extra, EntityFilter="Group")
        names = [g["GroupName"] for g in page["PolicyGroups"]]
        if names != [group]:
            time.sleep(2)
    assert names == [group], f"the attached policy lists groups {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
