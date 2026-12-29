"""list-activities-denied-under-a-grant-scoped-to-one-activity-arn."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-activities-denied-under-a-grant-scoped-to-one-activity-arn"
GROUP = "iam-scoping"
SERVICES = ["stepfunctions"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _until_allowed(fn, denied_code: str, what: str):
    """Retry ``fn`` while IAM has not yet propagated the grant that allows it (bounded)."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied_code or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"{what} never became allowed")


def _grant(activity_arn: str, list_everywhere: bool) -> str:
    statements = [{
        "Effect": "Allow",
        "Action": ["states:DescribeActivity", "states:ListActivities"],
        "Resource": activity_arn,
    }]
    if list_everywhere:
        statements.append({"Effect": "Allow", "Action": "states:ListActivities", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _listed_names(sfn) -> set:
    return {
        a["name"]
        for page in sfn.get_paginator("list_activities").paginate()
        for a in page["activities"]
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListActivities acts on no specific resource, so a grant naming one activity ARN allows
    DescribeActivity on it but leaves ListActivities AccessDeniedException until Resource "*".

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concept-create-iam-advanced.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    act_name = ctx.unique_name("sim2real-sfnla-")[:80]
    act_arn = sfn.create_activity(name=act_name, tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=act_arn), "ActivityDoesNotExist"))

    def reader(widened: bool):
        """A client signed as a new role holding the grant, and that role's session ARN."""
        role = ctx.unique_name("sim2real-sfnla-")[:64]
        trust = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                           "Action": "sts:AssumeRole"}],
        }
        role_arn = iam.create_role(
            RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
        iam.put_role_policy(RoleName=role, PolicyName="grant", PolicyDocument=_grant(act_arn, widened))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="grant"), "NoSuchEntity"
        ))
        issued = _until_allowed(
            lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="reader")["Credentials"],
            "AccessDenied", "AssumeRole",
        )
        client = ctx.client("stepfunctions", creds={
            "aws_access_key_id": issued["AccessKeyId"],
            "aws_secret_access_key": issued["SecretAccessKey"],
            "aws_session_token": issued["SessionToken"],
        })
        # the resource-level action on the named ARN is allowed once the grant is in effect
        seen = _until_allowed(
            lambda: client.describe_activity(activityArn=act_arn),
            "AccessDeniedException", "DescribeActivity",
        )
        assert seen["name"] == act_name, f"DescribeActivity returned name {seen['name']!r}"
        return client, f"arn:aws:sts::{ctx.account}:assumed-role/{role}/reader"

    scoped, caller = reader(False)
    code, message = _refused(lambda: scoped.list_activities())
    assert code == "AccessDeniedException", f"ListActivities under the ARN-scoped grant gave {code!r}"
    expected = (
        f"User: {caller} is not authorized to perform: states:ListActivities on resource: "
        f"arn:aws:states:{ctx.region}:{ctx.account}:activity:* because no identity-based policy "
        "allows the states:ListActivities action"
    )
    # the denial ends with a pointer to this request's authorization details, keyed by its id
    auth_id = message.rsplit(" ", 1)[-1]
    assert re.fullmatch(r"[0-9a-z]{20,32}", auth_id), f"the denial ends {auth_id!r}, not an authorization id"
    expected += (
        f". Go to https://{ctx.region}.console.aws.amazon.com/iam/home?region={ctx.region}"
        f"#/authorization-details/{auth_id} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
    )
    assert message == expected, f"denial message was {message!r}"

    widened, _ = reader(True)
    left = ctx.time_left()
    end = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    names = _until_allowed(lambda: _listed_names(widened), "AccessDeniedException", "ListActivities on *")
    while act_name not in names and time.monotonic() < end:
        time.sleep(2)
        names = _listed_names(widened)
    assert act_name in names, f"the Resource '*' grant listed {len(names)} activities, not this one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
