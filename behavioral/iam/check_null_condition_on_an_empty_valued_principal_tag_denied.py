"""null-condition-on-an-empty-valued-principal-tag-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "null-condition-on-an-empty-valued-principal-tag-denied"
GROUP = "authorization"
SERVICES = ["iam"]

# Codes a fresh access key or a just-changed tag answers with until IAM authorization sees it.
_NOT_YET = ("AccessDenied", "InvalidClientTokenId")
_DETAILS = re.compile(r"\. Go to (\S+#/authorization-details/)(\S+) for complete details")
_LINK = re.compile(r"https://(?:[a-z0-9-]+\.)*console\.aws\.amazon\.com/iam/home"
                   r"(?:\?region=[a-z0-9-]+)?#/authorization-details/")
_AUTHZ_ID = re.compile(r"[A-Za-z0-9]{8,}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_allowed(call, label: str):
    """``call()``'s answer once authorization admits it; ten tries, backing off from 1 s."""
    wait, last = 1.0, None
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            last = exc.response["Error"]
            if last["Code"] not in _NOT_YET:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    raise AssertionError(f"{label} stayed refused after ten tries, last answer {last!r}")


def _until_refused(call, label: str) -> dict:
    """The error ``call()`` raises once authorization refuses it; ten tries, backing off from 1 s.

    A success meanwhile means the earlier tag set is still in effect.
    """
    wait = 1.0
    for _ in range(10):
        try:
            call()
        except ClientError as exc:
            error = exc.response["Error"]
            if error["Code"] != "InvalidClientTokenId":
                return error
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    raise AssertionError(f"{label} was still allowed after ten tries")


def _user_tags_once(iam, user: str, settled, label: str) -> dict:
    """The user's tags once ``settled(tags)`` holds; ten reads, backing off from 1 s."""
    wait, held = 1.0, {}
    for _ in range(10):
        held = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=user)["Tags"]}
        if settled(held):
            return held
        time.sleep(wait)
        wait = min(wait * 2, 8.0)
    raise AssertionError(f"{label}: ListUserTags still returned {held!r} after ten reads")


def _denial(user_arn: str, action: str, role: str, message: str) -> str:
    """The exact AccessDenied text for ``action`` on ``role``; the console link and the
    authorization id it carries differ per request, so both are read back from ``message``
    and held to their form."""
    found = _DETAILS.search(message)
    link, authz = found.groups() if found else ("<missing link>", "<missing id>")
    assert _LINK.fullmatch(link), f"the denial's console link has an unexpected form: {link!r}"
    assert _AUTHZ_ID.fullmatch(authz), (
        f"the denial's authorization id is not an alphanumeric token: {len(authz)} characters"
    )
    return (
        f"User: {user_arn} is not authorized to perform: {action} on resource: role {role} "
        f"because no identity-based policy allows the {action} action. Go to {link}{authz} "
        "for complete details, or call the GetRequestAuthorizationDetails API with the "
        f"following authorization id: {authz}"
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A principal tag whose value is the empty string is present: a Null-true condition on its key
    denies the call while StringEquals "" allows another; with the tag removed both outcomes flip.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
    """
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real-behav-emptytag-")
    user, role = f"{stem}-caller", f"{stem}-subject"

    made = iam.create_user(UserName=user, Tags=[{"Key": "unit", "Value": ""},
                                                {"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    user_arn = made["User"]["Arn"]
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:user/{re.escape(user)}", user_arn), (
        f"CreateUser returned an ARN of unexpected form: {user_arn!r}"
    )

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    made_role = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                                Tags=[{"Key": "probe", "Value": stem},
                                      {"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = made_role["Role"]["Arn"]

    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "EqualsEmpty", "Effect": "Allow", "Action": "iam:ListRoleTags",
         "Resource": role_arn,
         "Condition": {"StringEquals": {"aws:PrincipalTag/unit": ""}}},
        {"Sid": "OnlyWithoutTheKey", "Effect": "Allow", "Action": "iam:GetRole",
         "Resource": role_arn,
         "Condition": {"Null": {"aws:PrincipalTag/unit": "true"}}},
    ]}
    iam.put_user_policy(UserName=user, PolicyName="unit-conditions",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="unit-conditions"),
        "NoSuchEntity"))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda k=key_id: iam.delete_access_key(UserName=user, AccessKeyId=k), "NoSuchEntity"))
    caller = ctx.client("iam", creds={"aws_access_key_id": key_id,
                                      "aws_secret_access_key": key["SecretAccessKey"]})

    held = _user_tags_once(iam, user, lambda t: "unit" in t, "after CreateUser")
    assert held["unit"] == "", (
        f"ListUserTags returned {held['unit']!r} under 'unit'; expected the empty value it was given"
    )

    seen = _until_allowed(lambda: caller.list_role_tags(RoleName=role),
                          "ListRoleTags under StringEquals \"\"")
    probe = {t["Key"]: t["Value"] for t in seen["Tags"]}.get("probe")
    assert probe == stem, f"ListRoleTags as the caller read probe={probe!r}, expected {stem!r}"

    try:
        got_role = caller.get_role(RoleName=role)
    except ClientError as exc:
        error = exc.response["Error"]
    else:
        raise AssertionError(
            f"GetRole under Null-true was allowed while the empty-valued tag is held: "
            f"{got_role['Role']['RoleName']!r}")
    got = (error["Code"], error["Message"])
    want = ("AccessDenied", _denial(user_arn, "iam:GetRole", role, error["Message"]))
    assert got == want, f"GetRole with the empty-valued tag held gave {got!r}, expected {want!r}"

    iam.untag_user(UserName=user, TagKeys=["unit"])
    left = _user_tags_once(iam, user, lambda t: "unit" not in t, "after UntagUser")
    assert left.get("sim2real") == CHECK, f"UntagUser removed more than 'unit': {left!r}"

    fetched = _until_allowed(lambda: caller.get_role(RoleName=role),
                             "GetRole under Null-true once the key is gone")
    assert fetched["Role"]["Arn"] == role_arn, (
        f"GetRole as the caller returned {fetched['Role']['Arn']!r}, expected the role it names"
    )

    error = _until_refused(lambda: caller.list_role_tags(RoleName=role),
                           "ListRoleTags under StringEquals \"\" once the key is gone")
    got = (error["Code"], error["Message"])
    want = ("AccessDenied", _denial(user_arn, "iam:ListRoleTags", role, error["Message"]))
    assert got == want, f"ListRoleTags without the tag gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
