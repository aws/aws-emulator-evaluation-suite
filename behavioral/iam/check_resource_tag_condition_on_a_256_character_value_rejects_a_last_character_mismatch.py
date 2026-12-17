"""resource-tag-condition-on-a-256-character-value-rejects-a-last-character-mismatch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-tag-condition-on-a-256-character-value-rejects-a-last-character-mismatch"
GROUP = "authorization"
SERVICES = ["iam"]

_TAG_KEY = "clearance"
_FULL_VALUE = "fedcba9876543210" * 16
_NEAR_VALUE = _FULL_VALUE[:-1] + "Z"
# A new access key and a new inline policy reach IAM authorization only after propagation.
_PROPAGATING = frozenset({"AccessDenied", "InvalidClientTokenId"})
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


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
    """``(code, message)`` of the error ``fn`` raises once its new key is recognised everywhere;
    an unexpected success raises too."""
    pause = 1.0
    for _ in range(10):
        try:
            result = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidClientTokenId":
                return err["Code"], err["Message"]
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
            continue
        raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")
    raise AssertionError("the new access key was still unrecognised after ten tries")


def _with_details_pointer(head: str, message: str) -> str:
    """``head`` plus the denial's trailing pointer to its per-request authorization details.

    Only the pointer's link and authorization id are read back, and the link must name that id.
    """
    _, _, tail = message.partition(head + ". Go to ")
    link, _, rest = tail.partition(" for complete details, or call the "
                                   "GetRequestAuthorizationDetails API with the following "
                                   "authorization id: ")
    authz_id = rest if rest and link.endswith(f"#/authorization-details/{rest}") else "<id>"
    return (f"{head}. Go to {link or '<link>'} for complete details, or call the "
            f"GetRequestAuthorizationDetails API with the following authorization id: {authz_id}")


def _allowed(fn, what: str):
    """``fn()`` once the new key and policy take effect; bounded backoff over IAM propagation."""
    delay = 1.0
    last = None
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            last = exc.response["Error"]
        if last["Code"] not in _PROPAGATING:
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what} still refused: {last!r}")


def _role(iam, name: str, value: str) -> None:
    iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": _TAG_KEY, "Value": value}, {"Key": "sim2real", "Value": CHECK}],
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An aws:ResourceTag condition compares all 256 characters of a tag value: a role whose value
    differs only in its last character is denied until it carries the exact value.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_iam-tags.html
    """
    iam = ctx.client("iam")
    prefix = ctx.unique_name("sim2real-behav-rtag-")
    user = f"{prefix}-caller"
    match_role = f"{prefix}-match"
    near_role = f"{prefix}-near"
    assert len(_FULL_VALUE) == 256 and len(_NEAR_VALUE) == 256

    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iam:GetRole",
            "Resource": f"arn:aws:iam::{ctx.account}:role/{prefix}-*",
            "Condition": {"StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": _FULL_VALUE}},
        }],
    }
    iam.put_user_policy(UserName=user, PolicyName="tag-gated-read",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="tag-gated-read"),
        "NoSuchEntity"))

    _role(iam, match_role, _FULL_VALUE)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=match_role), "NoSuchEntity"))
    _role(iam, near_role, _NEAR_VALUE)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=near_role), "NoSuchEntity"))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"))
    caller = ctx.client("iam", creds={"aws_access_key_id": key_id,
                                      "aws_secret_access_key": key["SecretAccessKey"]})

    got = _allowed(lambda: caller.get_role(RoleName=match_role), "GetRole on the matching role")
    seen = {t["Key"]: t["Value"] for t in got["Role"]["Tags"]}
    assert seen.get(_TAG_KEY) == _FULL_VALUE, (
        f"the matching role read back {len(seen.get(_TAG_KEY) or '')} characters under "
        f"{_TAG_KEY!r}, expected the 256-character value it was tagged with"
    )

    denied = _refusal(lambda: caller.get_role(RoleName=near_role))
    head = (
        f"User: arn:aws:iam::{ctx.account}:user/{user} is not authorized to perform: "
        f"iam:GetRole on resource: role {near_role} because no identity-based policy allows "
        "the iam:GetRole action"
    )
    expected = ("AccessDenied", _with_details_pointer(head, denied[1]))
    assert denied == expected, (
        f"GetRole on the role whose value differs in its 256th character gave {denied!r}, "
        f"expected {expected!r}"
    )

    stored = iam.list_role_tags(RoleName=near_role)["Tags"]
    near_seen = {t["Key"]: t["Value"] for t in stored}
    assert near_seen.get(_TAG_KEY) == _NEAR_VALUE, (
        f"the near role's stored value changed: {len(near_seen.get(_TAG_KEY) or '')} chars, "
        f"last {(near_seen.get(_TAG_KEY) or '')[-1:]!r}, expected its own value ending 'Z'"
    )

    iam.tag_role(RoleName=near_role, Tags=[{"Key": _TAG_KEY, "Value": _FULL_VALUE}])
    retagged = _allowed(lambda: caller.get_role(RoleName=near_role),
                        "GetRole on the retagged role")
    assert retagged["Role"]["RoleName"] == near_role, (
        f"GetRole after retagging returned role {retagged['Role']['RoleName']!r}, "
        f"expected {near_role!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
