"""group-at-policy-cap-reattach-of-attached-policy-succeeds."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-at-policy-cap-reattach-of-attached-policy-succeeds"
GROUP = "quotas"
SERVICES = ["iam"]

CAP = 10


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


def _attachments(iam, group):
    found = []
    for page in iam.get_paginator("list_attached_group_policies").paginate(GroupName=group):
        found.extend(p["PolicyArn"] for p in page["AttachedPolicies"])
    return found


def _wait_for(ctx, iam, group, want):
    """Poll until the group lists exactly ``want`` (as a sorted list) or the deadline passes."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90)))
    got = sorted(_attachments(iam, group))
    while got != want and time.monotonic() < deadline:
        time.sleep(2)
        got = sorted(_attachments(iam, group))
    return got


def _statement_doc(i):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": f"Cap{i}",
            "Effect": "Deny",
            "Action": "sqs:SendMessage",
            "Resource": f"arn:aws:sqs:*:*:sim2real-never-{i}",
        }],
    })


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With a group at its 10 managed policy quota, re-attaching one of the 10 succeeds: the quota
    counts distinct policies, and the group still lists each once with AttachmentCount 1.

    Reference: https://docs.aws.amazon.com/general/latest/gr/iam-service.html
    """
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-behav-capre-")
    iam.create_group(GroupName=group)
    ctx.on_cleanup(_teardown(lambda g=group: iam.delete_group(GroupName=g), "NoSuchEntity"))

    held = []
    for i in range(CAP):
        arn = iam.create_policy(
            PolicyName=f"{group}-{i}",
            PolicyDocument=_statement_doc(i),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Policy"]["Arn"]
        ctx.on_cleanup(_teardown(lambda a=arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
        assert arn == f"arn:aws:iam::{ctx.account}:policy/{group}-{i}", (
            f"CreatePolicy returned ARN {arn!r}, not one built from the account and name"
        )
        iam.attach_group_policy(GroupName=group, PolicyArn=arn)
        ctx.on_cleanup(
            _teardown(lambda a=arn: iam.detach_group_policy(GroupName=group, PolicyArn=a),
                      "NoSuchEntity")
        )
        held.append(arn)
    want = sorted(held)
    at_cap = _wait_for(ctx, iam, group, want)
    assert at_cap == want, f"the group lists {len(at_cap)} policies before the re-attach"

    again = held[-1]
    iam.attach_group_policy(GroupName=group, PolicyArn=again)

    after = _wait_for(ctx, iam, group, want)
    assert after == want, (
        f"after the re-attach the group lists {len(after)} entries, {len(set(after))} distinct"
    )
    deadline = time.monotonic() + 60.0
    while True:
        count = iam.get_policy(PolicyArn=again)["Policy"]["AttachmentCount"]
        page = iam.list_entities_for_policy(PolicyArn=again, EntityFilter="Group")
        names = [g["GroupName"] for g in page["PolicyGroups"]]
        if (count == 1 and names == [group]) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert count == 1, f"the re-attached policy reports AttachmentCount {count!r}"
    assert names == [group], f"the re-attached policy names groups {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
