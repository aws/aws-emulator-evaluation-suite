"""set-type-configuration-grant-on-another-type-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-type-configuration-grant-on-another-type-denied"
GROUP = "permissions"
SERVICES = ["cloudformation", "iam"]

_ACTION = "cloudformation:SetTypeConfiguration"
_POLICY_NAME = "sim2real-set-type-configuration"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _framed(got, code, head, tail):
    """Assert ``got`` is ``(code, head + <value> + tail)``; return the value the request named."""
    assert got[0] == code, f"expected {code!r}, got {got!r}"
    message = got[1]
    assert message.startswith(head) and message.endswith(tail), (
        f"expected a message {head!r}...{tail!r}, got {message!r}"
    )
    return message[len(head):len(message) - len(tail)]


def _expect_not_found(got, type_name):
    named = _framed(got, "TypeNotFoundException", "The type '", "' cannot be found.")
    assert named == type_name, f"the not-found answer names {named!r}, expected {type_name!r}"


def _make_role(ctx, iam, partition, name, resource):
    """A role this account may assume, allowed SetTypeConfiguration only on ``resource``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _grant(ctx, iam, name, resource)
    return arn


def _grant(ctx, iam, role, resource):
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": resource}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))


def _assume(ctx, sts, role_arn, session):
    """Credentials for ``role_arn``, retried while a new role's trust propagates."""
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _set_config(cfn, type_name):
    return cfn.set_type_configuration(
        Type="RESOURCE", TypeName=type_name, Configuration='{"Mode": "strict"}'
    )


def _until_authorized(cfn, type_name):
    """The refusal once the role's policy authorizes the call; IAM propagation is retried."""
    for attempt in range(10):
        got = _refusal(lambda: _set_config(cfn, type_name))
        if got[0] != "AccessDenied" or attempt == 9:
            return got
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IAM authorizes SetTypeConfiguration against the type's ARN with a /* suffix: a grant on another
    type's ARN is denied naming that resource, and the same role scoped to this type is authorized.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    suffix = ctx.unique_name("x").replace("-", "")[-12:]
    type_name = f"Simreal{suffix}::Absent::Widget"
    prefix = f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:type/resource/"
    type_arn = f"{prefix}Simreal{suffix}-Absent-Widget"
    other_arn = f"{prefix}Simreal{suffix}-Absent-Gadget"

    scoped_name = ctx.unique_name("sim2real-stc-scoped-")
    open_name = ctx.unique_name("sim2real-stc-open-")
    scoped_arn = _make_role(ctx, iam, partition, scoped_name, f"{other_arn}/*")
    open_arn = _make_role(ctx, iam, partition, open_name, "*")

    # Positive control: the Resource "*" grant reaches the registry, which answers that the
    # private type does not exist.
    open_cfn = ctx.client("cloudformation", creds=_assume(ctx, sts, open_arn, "stc-open"))
    _expect_not_found(_until_authorized(open_cfn, type_name), type_name)

    session = "stc-scoped"
    scoped_cfn = ctx.client("cloudformation", creds=_assume(ctx, sts, scoped_arn, session))
    # The denial frames the caller and the resource evaluated; each is graded as a value.
    middle = _framed(_refusal(lambda: _set_config(scoped_cfn, type_name)), "AccessDenied",
                     "User: ", f" because no identity-based policy allows the {_ACTION} action")
    parts = middle.split(f" is not authorized to perform: {_ACTION} on resource: ")
    assert len(parts) == 2, f"the denial does not name the action and a resource: {middle!r}"
    caller, resource = parts
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{scoped_name}/{session}"
    assert caller == session_arn, f"the denial names a caller of length {len(caller)}"
    assert resource == f"{type_arn}/*", f"the denial names resource {resource!r}"

    doc = iam.get_role_policy(RoleName=scoped_name, PolicyName=_POLICY_NAME)["PolicyDocument"]
    resources = [s["Resource"] for s in doc["Statement"]]
    assert resources == [f"{other_arn}/*"], f"the scoped role's policy names {resources!r}"

    # Restore: re-scope the same role's grant to this type's ARN and the identical call is
    # authorized, reaching the registry's not-found answer.
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": f"{type_arn}/*"}]}
    iam.put_role_policy(RoleName=scoped_name, PolicyName=_POLICY_NAME,
                        PolicyDocument=json.dumps(doc))
    _expect_not_found(_until_authorized(scoped_cfn, type_name), type_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
