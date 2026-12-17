"""delete-parameters-not-authorized-by-delete-parameter-alone-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-parameters-not-authorized-by-delete-parameter-alone-rejected"
GROUP = "iam-authorization"
SERVICES = ["iam", "ssm", "sts"]

_POLICY = "parameter-deletes"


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


def _denial(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused, but it answered {answer!r}")


def _settled(fn):
    """``fn()`` once a just-written role policy or session is in effect; bounded at 10 tries."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 10))
    raise AssertionError("unreachable")


def _statements(actions: list[str], resource: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": resource},
        {"Effect": "Allow", "Action": actions, "Resource": resource},
    ]})


def _session_client(ctx, sts, role_arn: str, session: str):
    """An SSM client signed as ``session`` of the role; a fresh trust policy may lag."""
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 10))
    return ctx.client("ssm", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _put(ctx, ssm, name: str, value: str) -> None:
    ssm.put_parameter(Name=name, Value=value, Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed ssm:DeleteParameter, but not ssm:DeleteParameters, cannot batch-delete that
    parameter and it survives; adding ssm:DeleteParameters lets the same batch call delete one.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-setting-up.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ssm = ctx.client("ssm")

    prefix = "/" + ctx.unique_name("sim2real-xsvc-dpauth")
    first = f"{prefix}/first"
    second = f"{prefix}/second"
    _put(ctx, ssm, first, "kept-after-refusal")
    scope = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{prefix}/*"

    role = ctx.unique_name("sim2real-xsvc-dpa-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY,
                        PolicyDocument=_statements(["ssm:DeleteParameter"], scope))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    session = ctx.unique_name("sim2real-dpa-")
    as_role = _session_client(ctx, sts, role_arn, session)
    seen = _settled(lambda: as_role.get_parameter(Name=first))["Parameter"]["Value"]
    assert seen == "kept-after-refusal", f"the role read {seen!r} from the parameter it may read"

    code, message = _denial(lambda: as_role.delete_parameters(Names=[first]))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to "
        f"perform: ssm:DeleteParameters on resource: "
        f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{first} because no identity-based "
        "policy allows the ssm:DeleteParameters action",
    ), f"DeleteParameters under a DeleteParameter-only policy answered {code!r}: {message!r}"

    still = ssm.get_parameter(Name=first)["Parameter"]["Value"]
    assert still == "kept-after-refusal", f"after the refusal the parameter reads {still!r}"

    # The statement does authorize the single-name delete it names.
    as_role.delete_parameter(Name=first)
    code, message = _denial(lambda: ssm.get_parameter(Name=first))
    assert (code, message) == ("ParameterNotFound", ""), (
        f"after DeleteParameter the parameter answered {code!r}: {message!r}"
    )

    _put(ctx, ssm, second, "removed-by-batch")
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY,
                        PolicyDocument=_statements(["ssm:DeleteParameter", "ssm:DeleteParameters"],
                                                   scope))
    out = _settled(lambda: as_role.delete_parameters(Names=[second]))
    assert (out.get("DeletedParameters"), out.get("InvalidParameters")) == ([second], []), (
        f"DeleteParameters with its own action allowed answered {out!r}"
    )
    code, message = _denial(lambda: ssm.get_parameter(Name=second))
    assert (code, message) == ("ParameterNotFound", ""), (
        f"after DeleteParameters the parameter answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
