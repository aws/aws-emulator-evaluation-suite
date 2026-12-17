"""put-group-policy-members-read-back-as-given-with-punctuated-name-and-latin1-text."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-group-policy-members-read-back-as-given-with-punctuated-name-and-latin1-text"
GROUP = "inline-policy-round-trip"
SERVICES = ["iam"]

# Every punctuation character the policy-name pattern admits: _ + = , . @ -
_POLICY_NAME = "team_a+b=c,d.e@f-g"

# A Condition value outside ASCII but inside Latin-1, which the document pattern admits.
_DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadQueuesForTheTeam",
            "Effect": "Allow",
            "Action": ["sqs:ListQueues", "sqs:GetQueueAttributes"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalTag/team": "équipe-für-año"}},
        }
    ],
}


def _absent_ok(undo):
    """Run ``undo``; only NoSuchEntity means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return run_undo


def _converged(iam, group: str, budget_s: float) -> tuple[dict, list]:
    """Poll GetGroupPolicy and ListGroupPolicies until the policy is readable and listed."""
    deadline = time.monotonic() + budget_s
    while True:
        got = None
        try:
            got = iam.get_group_policy(GroupName=group, PolicyName=_POLICY_NAME)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        names = [
            n
            for page in iam.get_paginator("list_group_policies").paginate(GroupName=group)
            for n in page["PolicyNames"]
        ]
        if got is not None and _POLICY_NAME in names:
            return got, names
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s the policy is still not readable and listed: "
                f"GetGroupPolicy found={got is not None}, ListGroupPolicies returned {names!r}"
            )
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetGroupPolicy returns GroupName, PolicyName and PolicyDocument exactly as PutGroupPolicy set
    them, for a name using every allowed punctuation mark and a document holding Latin-1 text.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutGroupPolicy.html
    """
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-gp-")
    iam.create_group(GroupName=group)
    ctx.on_cleanup(_absent_ok(lambda: iam.delete_group(GroupName=group)))

    iam.put_group_policy(
        GroupName=group, PolicyName=_POLICY_NAME,
        PolicyDocument=json.dumps(_DOCUMENT, ensure_ascii=False),
    )
    ctx.on_cleanup(_absent_ok(
        lambda: iam.delete_group_policy(GroupName=group, PolicyName=_POLICY_NAME)
    ))

    got, names = _converged(iam, group, min(60.0, (ctx.time_left() or 900.0) / 2))
    assert got["GroupName"] == group, f"GroupName read back as {got['GroupName']!r}, expected {group!r}"
    assert got["PolicyName"] == _POLICY_NAME, (
        f"PolicyName read back as {got['PolicyName']!r}, expected {_POLICY_NAME!r}"
    )
    assert got["PolicyDocument"] == _DOCUMENT, (
        f"PolicyDocument read back as {got['PolicyDocument']!r}, expected {_DOCUMENT!r}"
    )
    assert names == [_POLICY_NAME], f"ListGroupPolicies returned {names!r}, expected [{_POLICY_NAME!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
