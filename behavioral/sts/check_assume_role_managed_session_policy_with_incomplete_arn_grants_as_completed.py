"""assume-role-managed-session-policy-with-incomplete-arn-grants-as-completed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-managed-session-policy-with-incomplete-arn-grants-as-completed"
GROUP = "session-policy"
SERVICES = ["sts"]

# Only the service field is given; a stored managed policy expands the rest to wildcards.
_PARTIAL = "arn:aws:ssm"


def _drop(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _retrying(fn, code: str, budget_s: float):
    """Call ``fn``, retrying ``code`` while a new role or policy becomes visible to its reader."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or time.monotonic() > deadline:
                raise
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    return fn()


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(got)!r}")


def _doc(action: str, resource: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
    })


def _session(ctx, assumed):
    keys = assumed["Credentials"]
    return ctx.client("ssm", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A customer managed policy whose Resource is the bare arn:aws:ssm is accepted in AssumeRole
    PolicyArns and lets the session read a parameter, while a managed session policy that names
    another resource leaves that read denied.
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = max(20.0, min(90.0, left / 5))

    base = ctx.unique_name("sim2real-mspa-")
    secret_value = ctx.unique_name("held-")
    ssm.put_parameter(
        Name=base, Value=secret_value, Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_drop(lambda n=base: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    param_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter/{base}"

    partial_arn = iam.create_policy(
        PolicyName=f"{base}-partial", PolicyDocument=_doc("ssm:GetParameter", _PARTIAL),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_drop(lambda a=partial_arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
    elsewhere_arn = iam.create_policy(
        PolicyName=f"{base}-elsewhere",
        PolicyDocument=_doc("ssm:GetParameter", f"{param_arn}-absent"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_drop(lambda a=elsewhere_arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))

    kept = iam.get_policy_version(PolicyArn=partial_arn, VersionId="v1")["PolicyVersion"]
    kept_doc = kept["Document"]
    if isinstance(kept_doc, str):
        kept_doc = json.loads(kept_doc)
    kept_resource = kept_doc["Statement"][0]["Resource"]
    assert kept_resource == _PARTIAL, (
        f"the managed policy stored Resource {kept_resource!r}, expected {_PARTIAL!r} as written"
    )

    role = base[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="own-parameter",
        PolicyDocument=_doc("ssm:GetParameter", param_arn),
    )
    ctx.on_cleanup(_drop(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="own-parameter"),
        "NoSuchEntity",
    ))

    via_partial = _retrying(
        lambda: sts.assume_role(
            RoleArn=role_arn, RoleSessionName="partial-managed", PolicyArns=[{"arn": partial_arn}]
        ),
        "AccessDenied", budget,
    )
    reader = _session(ctx, via_partial)
    got = _retrying(
        lambda: reader.get_parameter(Name=base), "AccessDeniedException", budget
    )["Parameter"]["Value"]
    assert got == secret_value, (
        f"the session under the partial-ARN managed policy read {got!r}, expected {secret_value!r}"
    )

    via_elsewhere = sts.assume_role(
        RoleArn=role_arn, RoleSessionName="other-managed", PolicyArns=[{"arn": elsewhere_arn}]
    )
    outsider = _session(ctx, via_elsewhere)
    code, message = _refusal(lambda: outsider.get_parameter(Name=base))
    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/other-managed"
    assert (code, message) == ("AccessDeniedException", (
        f"User: {session_arn} is not authorized to perform: ssm:GetParameter on resource: "
        f"{param_arn} because no session policy allows the ssm:GetParameter action"
    )), f"the session whose managed policy names another parameter got {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
