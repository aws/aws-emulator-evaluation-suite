"""iam-rejects-neptune-service-principal-in-trust-policy."""

from __future__ import annotations

import json


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "iam-rejects-neptune-service-principal-in-trust-policy"
GROUP = "validation-boundary"
SERVICES = ['ec2', 'lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _err_code_and_message(fn):
    """The (code, message) a ClientError carries when fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


#: An error code meaning the target is already gone. A teardown that finds nothing to do has
#: succeeded, and raising for it would make every check that deletes its own resources on the
#: happy path look like it leaked.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _teardown(fn):
    """Run a teardown step. Returns if the target is already gone, otherwise raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in _ABSENT_CODES):
            return
        raise


def _create_role(ctx, service, *, managed=(), inline=None, kind="role"):
    """Create an IAM role trusted by *service*, register its teardown, return {name, arn}."""
    iam = ctx.client("iam")
    name = _xname(ctx, kind)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_tags_kv(),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    for pol in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps(inline))
    return {"name": name, "arn": arn}


def _delete_role(ctx, name):
    """Detach the managed policies and drop the inline ones first — IAM refuses otherwise."""
    iam = ctx.client("iam")
    try:
        attached = iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]
        inline = iam.list_role_policies(RoleName=name)["PolicyNames"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    for pol in attached:
        _teardown(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]))
    for pol_name in inline:
        _teardown(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n))
    _teardown(lambda: iam.delete_role(RoleName=name))


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """`Principal.Service` is a free string in the policy grammar, but IAM validates it against
    the set of principals that actually exist and refuses `neptune.amazonaws.com` outright —
    Neptune assumes roles as rds.amazonaws.com because it runs on RDS infrastructure.
    """
    iam = ctx.client("iam")

    def _trust(service):
        return json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service},
             "Action": "sts:AssumeRole"}]})

    bad_name = _xname(ctx, "npt-badtrust")
    ctx.on_cleanup(lambda: _delete_role(ctx, bad_name))
    code, message = _err_code_and_message(lambda: iam.create_role(
        RoleName=bad_name, AssumeRolePolicyDocument=_trust("neptune.amazonaws.com"),
        Tags=_tags_kv()))
    assert code == "MalformedPolicyDocument", (
        f"a trust policy naming neptune.amazonaws.com must fail MalformedPolicyDocument, got "
        f"{code!r} — IAM validates service principals against the ones that exist, and Neptune is "
        f"not one of them"
    )
    assert message == 'Invalid principal in policy: "SERVICE":"neptune.amazonaws.com"', (
        f"MalformedPolicyDocument must name the rejected principal, got message {message!r}"
    )

    # The effect is absent: the rejected create left no role.
    absent_code, absent_message = _err_code_and_message(lambda: iam.get_role(RoleName=bad_name))
    assert absent_code == "NoSuchEntity", (
        f"the rejected role {bad_name!r} still resolves (get_role gave {absent_code!r})"
    )
    assert absent_message == f"The role with name {bad_name} cannot be found.", (
        f"NoSuchEntity must name the role {bad_name!r}, got message {absent_message!r}"
    )

    # Positive control: the same document with rds.amazonaws.com is accepted, which is the
    # reason the loader role works at all.
    good = _create_role(ctx, "rds.amazonaws.com", kind="npt-goodtrust")
    got = iam.get_role(RoleName=good["name"])["Role"]["AssumeRolePolicyDocument"]
    assert got["Statement"][0]["Principal"] == {"Service": "rds.amazonaws.com"}, (
        f"the control role's trust principal reads {got['Statement'][0]['Principal']!r}, expected "
        f"rds.amazonaws.com"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
