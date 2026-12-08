"""deny-on-the-tags-arn-blocks-tagging-but-not-updating-the-usage-plan-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deny-on-the-tags-arn-blocks-tagging-but-not-updating-the-usage-plan-rejected"
GROUP = "tag-based-access"
SERVICES = ["apigateway", "iam"]

_SESSION = "plan-editor"
_POLICY = "edit-plans"
_IAM_WAIT_S = 90.0
# A new role or session is refused with these until IAM and STS have propagated it.
_NOT_YET = {"AccessDenied", "AccessDeniedException", "UnrecognizedClientException"}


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises once every endpoint knows the new session."""
    delay = 1.0
    for _ in range(10):
        try:
            result = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "UnrecognizedClientException":
                return code, exc.response["Error"].get("Message", "")
        else:
            raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the new session was still unrecognized after 10 attempts")


def _until_allowed(fn, what: str):
    """Call ``fn`` until a new role or session is in effect, within a bounded wait."""
    deadline = time.monotonic() + _IAM_WAIT_S
    delay = 1.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET:
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"{what} still refused after {_IAM_WAIT_S:.0f}s: {exc}")
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what} still refused after 10 attempts")


def _editor(ctx, label: str, statements: list):
    """An apigateway client signed as a new role holding ``statements``."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name(f"sim2real-tagdeny-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
                             "NoSuchEntity"))
    c = _until_allowed(lambda: sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION),
                       f"AssumeRole of the {label} role")["Credentials"]
    return ctx.client("apigateway", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit deny on arn:aws:apigateway:*::/tags* refuses TagResource on a usage plan while the
    same role still updates that plan; a twin role without the deny tags it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-tagging-iam-policy.html
    """
    ag = ctx.client("apigateway")
    plan_id = ag.create_usage_plan(name=ctx.unique_name("sim2real-tagdeny-plan-"),
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_usage_plan(usagePlanId=plan_id),
                             "NotFoundException"))
    plan_arn = f"arn:aws:apigateway:{ctx.region}::/usageplans/{plan_id}"

    allow_all = {"Effect": "Allow", "Action": "apigateway:*", "Resource": "*"}
    deny_tags = {"Effect": "Deny", "Action": "apigateway:*",
                 "Resource": "arn:aws:apigateway:*::/tags*"}
    denied = _editor(ctx, "deny", [allow_all, deny_tags])
    control = _editor(ctx, "allow", [allow_all])

    note = ctx.unique_name("edited-")
    _until_allowed(lambda: denied.update_usage_plan(usagePlanId=plan_id, patchOperations=[
        {"op": "replace", "path": "/description", "value": note}]), "UpdateUsagePlan")
    seen = ag.get_usage_plan(usagePlanId=plan_id)
    assert seen.get("description") == note, (
        f"the role under the tags deny could not update the plan: description {seen.get('description')!r}")

    _until_allowed(lambda: control.tag_resource(resourceArn=plan_arn, tags={"owner": "control"}),
                   "TagResource by the role without the deny")

    code, message = _refusal(
        lambda: denied.tag_resource(resourceArn=plan_arn, tags={"owner": "deny"}))
    assert code == "AccessDeniedException", (
        f"tagging under the tags deny gave code {code!r}: {message!r}")
    assert (message.startswith("User: arn:aws:sts::")
            and " is not authorized to perform: apigateway:PUT on resource: arn:aws:apigateway:"
            in message
            and message.endswith(" with an explicit deny in an identity-based policy")), (
        f"tagging under the tags deny was refused with {message!r}")

    held = ag.get_tags(resourceArn=plan_arn)["tags"]
    assert held.get("owner") == "control", (
        f"the plan's owner tag is {held.get('owner')!r}; the refused TagResource must not change it")
    assert held.get("sim2real") == CHECK, f"the plan lost its create-time tag: {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
