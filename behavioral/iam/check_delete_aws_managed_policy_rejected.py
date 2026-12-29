"""delete-aws-managed-policy-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-aws-managed-policy-rejected"
GROUP = "managed-policies"
SERVICES = ["iam"]

_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "iam:ListUsers", "Resource": "*"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the delete was accepted, expected a refusal: {result!r}")


def _gone(iam, arn: str) -> tuple[str, str]:
    """(code, message) of GetPolicy once the deleted policy stops reading back, at most 10 reads."""
    for attempt in range(10):
        try:
            iam.get_policy(PolicyArn=arn)
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", "")
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the deleted customer policy still reads back after 10 reads")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeletePolicy removes a customer managed policy but refuses an AWS managed one, which
    stays readable with the same default version afterwards.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-vs-inline.html
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-delmgd-")

    own = iam.create_policy(
        PolicyName=name,
        PolicyDocument=json.dumps(_DOC),
        Tags=[{"Key": "sim2real", "Value": "delete-aws-managed-policy-rejected"}],
    )["Policy"]
    own_arn = own["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_policy(PolicyArn=own_arn), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:policy/{re.escape(name)}", own_arn), (
        f"created policy ARN {own_arn!r} is not arn:<partition>:iam::<account>:policy/<name>"
    )

    # Positive control: the same operation deletes a policy this account owns.
    iam.delete_policy(PolicyArn=own_arn)
    code, message = _gone(iam, own_arn)
    assert (code, message) == ("NoSuchEntity", f"Policy {own_arn} was not found."), (
        f"reading the deleted customer policy answered {code!r} {message!r}"
    )

    partition = own_arn.split(":")[1]
    managed_arn = f"arn:{partition}:iam::aws:policy/IAMReadOnlyAccess"
    before = iam.get_policy(PolicyArn=managed_arn)["Policy"]

    code, message = _refusal(lambda: iam.delete_policy(PolicyArn=managed_arn))
    assert (code, message) == (
        "AccessDenied",
        "Cannot delete policies outside your own account.",
    ), f"deleting an AWS managed policy answered {code!r} {message!r}"

    after = iam.get_policy(PolicyArn=managed_arn)["Policy"]
    assert after["Arn"] == managed_arn, f"managed policy read back as {after['Arn']!r}"
    assert after["DefaultVersionId"] == before["DefaultVersionId"], (
        f"managed policy default version moved from {before['DefaultVersionId']!r} "
        f"to {after['DefaultVersionId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
