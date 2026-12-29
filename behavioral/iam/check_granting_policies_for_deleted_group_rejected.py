"""granting-policies-for-deleted-group-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "granting-policies-for-deleted-group-rejected"
GROUP = "access-analysis"
SERVICES = ["iam"]

_S3_READ = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
})


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _removing(call):
    """Teardown running ``call``; NoSuchEntity is the only answer taken as already gone."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return go


def _s3_policy_names(iam, arn: str) -> list:
    entries = iam.list_policies_granting_service_access(
        Arn=arn, ServiceNamespaces=["s3"])["PoliciesGrantingServiceAccess"]
    return sorted(p["PolicyName"] for e in entries for p in e["Policies"])


def _until(ctx, probe, what: str):
    """Poll ``probe()`` until it returns a truthy value; deletions and creates propagate."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPoliciesGrantingServiceAccess on a deleted group's ARN fails NoSuchEntity, as does a policy
    write to it; a group recreated under that name lists none of the old group's policies.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListPoliciesGrantingServiceAccess.html
    """
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-lpgdel-")
    policy = f"{group}-read"

    iam.create_group(GroupName=group)
    ctx.on_cleanup(_removing(lambda: iam.delete_group(GroupName=group)))
    group_arn = iam.get_group(GroupName=group)["Group"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:group/{re.escape(group)}", group_arn), (
        f"GetGroup returned ARN {group_arn!r} for group {group!r}"
    )
    iam.put_group_policy(GroupName=group, PolicyName=policy, PolicyDocument=_S3_READ)
    ctx.on_cleanup(_removing(lambda: iam.delete_group_policy(GroupName=group, PolicyName=policy)))

    _until(ctx, lambda: _s3_policy_names(iam, group_arn) == [policy],
           "the live group listing its inline s3 policy")

    iam.delete_group_policy(GroupName=group, PolicyName=policy)
    iam.delete_group(GroupName=group)

    def _refused():
        try:
            _s3_policy_names(iam, group_arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"] == "NoSuchEntity"
        return False

    _until(ctx, _refused, "the deleted group's listing being refused")
    code, message = _refusal(lambda: _s3_policy_names(iam, group_arn))
    assert (code, message) == ("NoSuchEntity", f"ARN {group_arn} does not exist."), (
        f"listing grants for the deleted group answered {(code, message)!r}"
    )

    code, message = _refusal(
        lambda: iam.put_group_policy(GroupName=group, PolicyName=policy, PolicyDocument=_S3_READ))
    assert (code, message) == ("NoSuchEntity", f"The group with name {group} cannot be found."), (
        f"a policy write to the deleted group answered {(code, message)!r}"
    )

    iam.create_group(GroupName=group)
    again = iam.get_group(GroupName=group)["Group"]["Arn"]
    assert again == group_arn, "a group recreated under the same name and path took a different ARN"

    def _answer():
        try:
            return (_s3_policy_names(iam, again),)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
            return None

    (names,) = _until(ctx, _answer, "the recreated group's listing answering")
    assert names == [], f"the recreated group listed s3 policies it was never given: {names!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
