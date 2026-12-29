"""tag-resource-request-tag-condition-gates-tag-values."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-request-tag-condition-gates-tag-values"
GROUP = "iam-policy"
SERVICES = ["iam", "savingsplans", "sts"]

_DOC_NAME = "tag-only-cost-center"


def _teardown(undo, *not_found: str):
    """Teardown that raises on any failure except the resource's own not-found ``codes``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role_client(ctx, sts, role_arn: str, tag: str):
    """Savings Plans client signed as a new session of the role, retrying trust propagation."""
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=tag)["Credentials"]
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


def _tagging(sp, arn: str, labels: dict[str, str]):
    """``("ok", None)`` for an accepted TagResource, else the refusal's ``(code, message)``."""
    try:
        sp.tag_resource(resourceArn=arn, tags=labels)
        return "ok", None
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource evaluates aws:RequestTag and aws:TagKeys before the plan lookup: matching tags
    reach the service (plan not found), another value or an extra key is denied.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_savingsplans.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    caller = ctx.client("savingsplans")
    plan_arn = f"arn:aws:savingsplans::{ctx.account}:savingsplan/{uuid.uuid4()}"
    allowed_tags = {"cost-center": "ledger"}
    missing = ("ResourceNotFoundException", f"Resource with resourceArn: {plan_arn} doesn't exist")

    own = _tagging(caller, plan_arn, allowed_tags)
    assert own == missing, f"the caller tagging a plan never created got {own!r}"

    role = ctx.unique_name("sim2real-xsvc-sptag-")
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
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_DOC_NAME), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_DOC_NAME, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "savingsplans:TagResource",
            "Resource": f"arn:aws:savingsplans::{ctx.account}:savingsplan/*",
            "Condition": {
                "StringEquals": {"aws:RequestTag/cost-center": "ledger"},
                "ForAllValues:StringEquals": {"aws:TagKeys": ["cost-center"]},
            },
        }],
    }))

    for attempt in range(10):
        session = f"tag-{attempt}"
        sp = _role_client(ctx, sts, role_arn, session)
        matched = _tagging(sp, plan_arn, allowed_tags)
        if matched[0] != "AccessDeniedException" or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    assert matched == missing, f"tags matching the condition answered {matched!r}, not {missing!r}"

    denial = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to "
        f"perform: savingsplans:TagResource on resource: {plan_arn} because no identity-based "
        "policy allows the savingsplans:TagResource action",
    )
    other_value = _tagging(sp, plan_arn, {"cost-center": "audit"})
    assert other_value == denial, f"a different tag value: expected {denial!r}, got {other_value!r}"

    extra_key = _tagging(sp, plan_arn, {"cost-center": "ledger", "owner": "finance"})
    assert extra_key == denial, f"an extra tag key: expected {denial!r}, got {extra_key!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
