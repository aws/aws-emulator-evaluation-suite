"""delete-activity-refused-by-resource-tag-deny."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-activity-refused-by-resource-tag-deny"
GROUP = "tag-based-authorization"
SERVICES = ["iam", "stepfunctions"]

_GUARDED = "production"
_OPEN = "staging"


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
    """``(code, message)`` of a refused call; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _caller_role(ctx, iam, policy: dict) -> str:
    """A role this account may assume, holding ``policy`` inline."""
    role = ctx.unique_name("sim2real-xsvc-tagdeny-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="activity-access", PolicyDocument=json.dumps(policy))
    return role


def _session(ctx, sts, role: str, session: str):
    """Fresh credentials of ``role``; returns (assumed-role ARN, sfn client signing with them)."""
    # A new role is not assumable until IAM has propagated it; nothing reports that, so retry.
    for attempt in range(10):
        try:
            assumed = sts.assume_role(
                RoleArn=f"arn:aws:iam::{ctx.account}:role/{role}", RoleSessionName=session
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    keys = assumed["Credentials"]
    client = ctx.client("stepfunctions", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return assumed["AssumedRoleUser"]["Arn"], client


def _delete_when_permitted(sfn_as_role, arn: str) -> None:
    """DeleteActivity as the role, waiting out the propagation of its fresh grant."""
    for attempt in range(10):
        try:
            sfn_as_role.delete_activity(activityArn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _activity_gone(sfn, arn: str) -> str:
    """DescribeActivity polled until it stops finding ``arn``; the delete is eventually visible."""
    deadline = time.monotonic() + 180
    while True:
        try:
            sfn.describe_activity(activityArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            return "still-described"
        time.sleep(2)


def _unusable(sfn, arn: str) -> None:
    """A deleted activity lists no tags and refuses a worker polling it for a task."""
    left = sfn.list_tags_for_resource(resourceArn=arn)["tags"]
    assert left == [], f"a deleted activity still lists {len(left)} tags"
    refused = _refusal(lambda: sfn.get_activity_task(activityArn=arn, workerName="after-delete"))
    expected = ("ActivityDoesNotExist", f"Activity Does Not Exist: '{arn}'")
    assert refused == expected, f"polling a deleted activity gave {refused!r}, expected {expected!r}"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity Deny on aws:ResourceTag/environment refuses DeleteActivity only for the activity
    carrying that tag value; an untagged-value twin is deleted, and retagging lifts the refusal.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/tag-based-policies.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    sfn = ctx.client("stepfunctions")

    arns = {}
    for env in (_GUARDED, _OPEN):
        name = ctx.unique_name(f"sim2real-xsvc-act-{env}-")
        arn = sfn.create_activity(
            name=name,
            tags=[{"key": "environment", "value": env}, {"key": "sim2real", "value": CHECK}],
        )["activityArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_activity(activityArn=a), "ActivityDoesNotExist"))
        arns[env] = arn

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:DeleteActivity", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": "states:DeleteActivity",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:ResourceTag/environment": _GUARDED}},
            },
        ],
    }
    role = _caller_role(ctx, iam, policy)
    caller_arn, sfn_as_role = _session(ctx, sts, role, "before-retag")

    # Positive control: the same grant deletes the activity whose tag the Deny does not match.
    _delete_when_permitted(sfn_as_role, arns[_OPEN])
    gone = _activity_gone(sfn, arns[_OPEN])
    assert gone == "ActivityDoesNotExist", f"the permitted delete left the activity readable: {gone!r}"
    _unusable(sfn, arns[_OPEN])

    refused = _refusal(lambda: sfn_as_role.delete_activity(activityArn=arns[_GUARDED]))
    expected = (
        "AccessDeniedException",
        f"User: {caller_arn} is not authorized to perform: states:DeleteActivity on resource: "
        f"{arns[_GUARDED]} with an explicit deny in an identity-based policy",
    )
    assert refused == expected, f"deleting the {_GUARDED}-tagged activity gave {refused!r}, expected {expected!r}"

    still = sfn.describe_activity(activityArn=arns[_GUARDED])
    assert still["activityArn"] == arns[_GUARDED], f"the refused activity is not readable: {still!r}"
    listed = sfn.list_tags_for_resource(resourceArn=arns[_GUARDED])["tags"]
    assert {"key": "environment", "value": _GUARDED} in listed, f"the guarded tag changed: {listed!r}"

    # Retagging the activity is the one change: the same role's identical delete now succeeds.
    sfn.tag_resource(resourceArn=arns[_GUARDED], tags=[{"key": "environment", "value": _OPEN}])
    retagged = sfn.list_tags_for_resource(resourceArn=arns[_GUARDED])["tags"]
    assert {"key": "environment", "value": _OPEN} in retagged, f"the retag did not land: {retagged!r}"
    _, sfn_after = _session(ctx, sts, role, "after-retag")
    _delete_when_permitted(sfn_after, arns[_GUARDED])
    gone = _activity_gone(sfn, arns[_GUARDED])
    assert gone == "ActivityDoesNotExist", f"the retagged activity survived its delete: {gone!r}"
    _unusable(sfn, arns[_GUARDED])

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
