"""delete-parameters-deletes-a-parameter-whose-delete-parameter-has-an-explicit-deny."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-parameters-deletes-a-parameter-whose-delete-parameter-has-an-explicit-deny"
GROUP = "iam-authorization"
SERVICES = ["iam", "ssm", "sts"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` the call ``fn`` is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was due: {answer!r}")


def _after_propagation(fn):
    """``fn()`` once a new role's session and policy reach SSM; at most 10 attempts."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny of ssm:DeleteParameter on a parameter blocks DeleteParameter only: the
    same role still removes that parameter through DeleteParameters, which has its own action.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-setting-up.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ssm = ctx.client("ssm")

    name = "/" + ctx.unique_name("sim2real-xsvc-dpdeny") + "/guarded"
    ssm.put_parameter(Name=name, Value="guarded-value", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    target = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{name}"

    role = ctx.unique_name("sim2real-xsvc-dpd-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["ssm:GetParameter", "ssm:DeleteParameter", "ssm:DeleteParameters"],
         "Resource": target},
        {"Effect": "Deny", "Action": "ssm:DeleteParameter", "Resource": target},
    ]})
    iam.put_role_policy(RoleName=role, PolicyName="deny-single-delete", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="deny-single-delete"),
        "NoSuchEntity"))

    session = ctx.unique_name("sim2real-dpd-")
    creds = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    scoped = ctx.client("ssm", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Reading through the role proves its policy is in effect before the Deny is graded.
    read = _after_propagation(lambda: scoped.get_parameter(Name=name))["Parameter"]["Value"]
    assert read == "guarded-value", f"the role read {read!r} from its own parameter"

    code, message = _refused(lambda: scoped.delete_parameter(Name=name))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to "
        f"perform: ssm:DeleteParameter on resource: {target} with an explicit deny in an "
        "identity-based policy",
    ), f"DeleteParameter under an explicit Deny answered {code!r}: {message!r}"
    kept = ssm.get_parameter(Name=name)["Parameter"]["Value"]
    assert kept == "guarded-value", f"after the denied delete the parameter reads {kept!r}"

    out = scoped.delete_parameters(Names=[name])
    assert (out.get("DeletedParameters"), out.get("InvalidParameters")) == ([name], []), (
        f"DeleteParameters beside a Deny of ssm:DeleteParameter answered {out!r}"
    )
    code, message = _refused(lambda: ssm.get_parameter(Name=name))
    assert (code, message) == ("ParameterNotFound", ""), (
        f"the batch-deleted parameter then answered {code!r}: {message!r}"
    )
    code, message = _refused(lambda: ssm.get_parameter_history(Name=name))
    assert (code, message) == ("ParameterNotFound", ""), (
        f"history of the batch-deleted parameter answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
