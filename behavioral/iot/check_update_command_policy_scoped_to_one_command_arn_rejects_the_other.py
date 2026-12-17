"""update-command-policy-scoped-to-one-command-arn-rejects-the-other."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-command-policy-scoped-to-one-command-arn-rejects-the-other'
GROUP = 'command-authorization'
SERVICES = ['iot']

_POLICY_NAME = "update-named-commands"
_SESSION = "command-editor"


def _quietly_gone(step, *missing: str):
    """Cleanup wrapper: the ``missing`` codes mean nothing is left to delete; others raise."""
    try:
        step()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _denial(fn):
    """``(code, message)`` of the refusal ``fn`` gets; it raises instead when ``fn`` succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be denied but returned {out!r}")


def _admitted(fn, what: str, attempts: int = 10):
    """Call ``fn`` until IAM propagation stops denying it, at most ``attempts`` times with backoff."""
    pause = 1.0
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == attempts:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what} was never admitted")


def _allow(region: str, account: str, *command_ids: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iot:UpdateCommand",
            "Resource": [f"arn:aws:iot:{region}:{account}:command/{c}" for c in command_ids],
        }],
    })


def _assume(sts, role_arn: str, attempts: int = 10):
    """Credentials of a session of ``role_arn``, retried while the new trust policy propagates."""
    pause = 1.0
    for attempt in range(1, attempts + 1):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == attempts:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"could not assume the role after {attempts} attempts")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity policy that allows iot:UpdateCommand on one command ARN admits updates to that
    command only: the other command is refused with AccessDeniedException and stays unchanged until
    its ARN is added to the policy.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    allowed = ctx.unique_name("sim2real-uca-")
    other = ctx.unique_name("sim2real-uco-")
    for command_id in (allowed, other):
        iot.create_command(
            commandId=command_id,
            namespace="AWS-IoT",
            displayName="original",
            payload={"content": json.dumps({"lamp": "off"}).encode(), "contentType": "application/json"},
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda c=command_id: _quietly_gone(
            lambda: iot.delete_command(commandId=c), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-ucr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _quietly_gone(lambda: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME,
                        PolicyDocument=_allow(ctx.region, ctx.account, allowed))
    ctx.on_cleanup(lambda r=role: _quietly_gone(
        lambda: iam.delete_role_policy(RoleName=r, PolicyName=_POLICY_NAME), "NoSuchEntity"))

    creds = _assume(sts, role_arn)
    editor = ctx.client("iot", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    _admitted(lambda: editor.update_command(commandId=allowed, displayName="edited"),
              "UpdateCommand on the command the policy names")
    assert iot.get_command(commandId=allowed)["displayName"] == "edited", (
        "the admitted update did not reach the named command"
    )

    code, text = _denial(lambda: editor.update_command(commandId=other, displayName="edited"))
    masked = (text.replace(f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}", "<caller>")
              .replace(f"arn:aws:iot:{ctx.region}:{ctx.account}:command/{other}", "<command>"))
    assert (code, masked) == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: iot:UpdateCommand on resource: <command> "
        "because no identity-based policy allows the iot:UpdateCommand action",
    ), f"UpdateCommand on the command outside the policy was refused with {code!r}: {text!r}"
    untouched = iot.get_command(commandId=other)["displayName"]
    assert untouched == "original", f"the refused update still changed displayName to {untouched!r}"

    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME,
                        PolicyDocument=_allow(ctx.region, ctx.account, allowed, other))
    _admitted(lambda: editor.update_command(commandId=other, displayName="edited"),
              "UpdateCommand once its ARN is in the policy")
    restored = iot.get_command(commandId=other)["displayName"]
    assert restored == "edited", f"after the policy named it, displayName read {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
