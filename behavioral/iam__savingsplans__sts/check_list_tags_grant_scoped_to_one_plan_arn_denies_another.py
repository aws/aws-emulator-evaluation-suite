"""list-tags-grant-scoped-to-one-plan-arn-denies-another."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-grant-scoped-to-one-plan-arn-denies-another"
GROUP = "iam-policy"
SERVICES = ["iam", "savingsplans", "sts"]

_GRANT = "one-plan-tag-read"


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: ``undo()`` must succeed unless it answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assumed(ctx, sts, role_arn: str, label: str):
    """A Savings Plans client on a new session of the role, retried while its trust propagates."""
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=label)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    return ctx.client("savingsplans", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _tag_read(sp, arn: str):
    """``("ok", tags)`` or the refusal's ``(code, message)`` for ListTagsForResource on ``arn``."""
    try:
        return "ok", sp.list_tags_for_resource(resourceArn=arn)["tags"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource authorizes on the plan ARN: a grant naming one plan ARN reaches the
    service for it (not found, as for the caller), while another plan ARN is denied.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_savingsplans.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    caller = ctx.client("savingsplans")
    granted_arn = f"arn:aws:savingsplans::{ctx.account}:savingsplan/{uuid.uuid4()}"
    other_arn = f"arn:aws:savingsplans::{ctx.account}:savingsplan/{uuid.uuid4()}"

    not_found = (
        "ResourceNotFoundException", f"Resource with resourceArn: {granted_arn} doesn't exist")
    own = _tag_read(caller, granted_arn)
    assert own == not_found, f"the caller reading tags of a plan never created got {own!r}"

    role = ctx.unique_name("sim2real-xsvc-sparn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_GRANT), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_GRANT, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "savingsplans:ListTagsForResource",
                       "Resource": granted_arn}],
    }))

    # Settled once the named ARN gets past authorization to the service's own answer.
    for attempt in range(10):
        label = f"arn-{attempt}"
        sp = _assumed(ctx, sts, role_arn, label)
        reached = _tag_read(sp, granted_arn)
        if reached[0] != "AccessDeniedException" or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    assert reached == not_found, f"the granted plan ARN answered {reached!r}, expected {not_found!r}"

    other_not_found = (
        "ResourceNotFoundException", f"Resource with resourceArn: {other_arn} doesn't exist")
    own_other = _tag_read(caller, other_arn)
    assert own_other == other_not_found, f"the caller reading the second ARN got {own_other!r}"

    denied = _tag_read(sp, other_arn)
    want = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{label} is not authorized to "
        f"perform: savingsplans:ListTagsForResource on resource: {other_arn} because no "
        "identity-based policy allows the savingsplans:ListTagsForResource action",
    )
    assert denied == want, f"a plan ARN outside the grant: expected {want!r}, got {denied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
