"""put-group-policy-with-principal-element-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-group-policy-with-principal-element-rejected"
GROUP = "inline-policy-validation"
SERVICES = ["iam"]


def _statement(**extra) -> dict:
    body = {"Effect": "Allow", "Action": "sns:ListTopics", "Resource": "*"}
    body.update(extra)
    return {"Version": "2012-10-17", "Statement": [body]}


def _absent_ok(undo):
    """Run ``undo``; only NoSuchEntity means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _policy_names(iam, group: str) -> list:
    """Every inline policy name ListGroupPolicies returns for ``group``, across all pages."""
    return [
        n
        for page in iam.get_paginator("list_group_policies").paginate(GroupName=group)
        for n in page["PolicyNames"]
    ]


def _wait_visible(iam, group: str, name: str, budget_s: float) -> dict:
    """Poll until GetGroupPolicy reads ``name`` and ListGroupPolicies lists it; return the read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = None
        try:
            got = iam.get_group_policy(GroupName=group, PolicyName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        names = _policy_names(iam, group)
        if got is not None and name in names:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s the stored policy is still not readable and listed: "
                f"GetGroupPolicy found={got is not None}, ListGroupPolicies returned {names!r}"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group inline policy is identity-based, so PutGroupPolicy refuses a statement carrying a
    Principal with MalformedPolicyDocument and stores nothing; the same statement without it is kept.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
    """
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-gpp-")
    iam.create_group(GroupName=group)
    ctx.on_cleanup(_absent_ok(lambda: iam.delete_group(GroupName=group)))

    kept = "without-principal"
    iam.put_group_policy(GroupName=group, PolicyName=kept, PolicyDocument=json.dumps(_statement()))
    ctx.on_cleanup(_absent_ok(lambda: iam.delete_group_policy(GroupName=group, PolicyName=kept)))
    control = _wait_visible(iam, group, kept, min(60.0, (ctx.time_left() or 900.0) / 2))["PolicyDocument"]
    assert control == _statement(), f"the control policy read back as {control!r}"

    refused = "with-principal"
    with_principal = _statement(Principal={"AWS": f"arn:aws:iam::{ctx.account}:root"})
    ctx.on_cleanup(_absent_ok(lambda: iam.delete_group_policy(GroupName=group, PolicyName=refused)))
    got = _refusal(lambda: iam.put_group_policy(
        GroupName=group, PolicyName=refused, PolicyDocument=json.dumps(with_principal),
    ))
    want = ("MalformedPolicyDocument", "Policy document should not specify a principal.")
    assert got == want, f"PutGroupPolicy with a Principal answered {got!r}, expected {want!r}"

    # The control is already visible, so a stored refused policy would show; read three times
    # to catch one that surfaces late.
    want_missing = ("NoSuchEntity", f"The group policy with name {refused} cannot be found.")
    for _ in range(3):
        missing = _refusal(lambda: iam.get_group_policy(GroupName=group, PolicyName=refused))
        assert missing == want_missing, (
            f"the refused policy was read back: GetGroupPolicy answered {missing!r}, expected {want_missing!r}"
        )
        names = _policy_names(iam, group)
        assert names == [kept], f"ListGroupPolicies returned {names!r}, expected only [{kept!r}]"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
