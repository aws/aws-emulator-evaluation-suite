"""create-permission-set-session-duration-off-pattern-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-permission-set-session-duration-off-pattern-rejected"
GROUP = "validation-rejected"
SERVICES = ["sso-admin"]

_INSTANCE_ARN = re.compile(r"arn:aws(?:-[a-z]{1,5}){0,3}:sso:::instance/((?:sso)?ins-[a-zA-Z0-9-.]{16})")

_DURATION_PATTERN = (
    r"(-?)P(?=\d|T\d)(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)([DW]))?"
    r"(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?"
)
_OFF_PATTERN = (
    "Value of input 'sessionDuration' failed to satisfy constraint: "
    f"Member must satisfy regular expression pattern: {_DURATION_PATTERN}"
)
_ACCOUNT_INSTANCE = "This operation is not supported for account instances of IAM Identity Center."


def _listed_instance_arns(sso) -> set:
    arns, token = set(), None
    while True:
        page = sso.list_instances(**({"NextToken": token} if token else {}))
        arns.update(i["InstanceArn"] for i in page.get("Instances", []))
        token = page.get("NextToken")
        if not token:
            return arns


def _drop_instance(sso, arn: str) -> None:
    """Delete the instance, then wait until the account no longer lists it."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    pause = 1.0
    for _ in range(10):
        if arn not in _listed_instance_arns(sso):
            return
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("the deleted Identity Center instance is still listed after the delete")


def _fresh_instance(ctx, sso, label: str) -> str:
    """A new account instance owned by this check, ACTIVE, removed when the check ends."""
    name = ctx.unique_name(f"sim2real-{label}-")
    pause = 2.0
    for attempt in range(10):
        try:
            arn = sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceArn"]
            break
        except ClientError as exc:
            # A previous instance's service-linked role may still be deleting; the create is refused.
            left = ctx.time_left()
            out_of_time = left is not None and left < pause + 150.0
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9 or out_of_time:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    ctx.on_cleanup(lambda a=arn: _drop_instance(sso, a))
    assert _INSTANCE_ARN.fullmatch(arn), f"CreateInstance returned an InstanceArn off its pattern ({len(arn)} characters)"
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 90.0)))
    status = None
    while time.monotonic() < deadline:
        status = sso.describe_instance(InstanceArn=arn)["Status"]
        if status == "ACTIVE":
            return arn
        assert status == "CREATE_IN_PROGRESS", f"new instance reached status {status!r}"
        time.sleep(2)
    raise AssertionError(f"new instance never became ACTIVE; last status {status!r}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """CreatePermissionSet refuses a SessionDuration off the ISO-8601 duration pattern with
    ValidationException naming the pattern, before any other check, while a legal duration on the
    same request passes validation and meets only the account-instance restriction.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_CreatePermissionSet.html
    """
    sso = ctx.client("sso-admin", config=Config(parameter_validation=False))
    instance_arn = _fresh_instance(ctx, sso, "psdur")
    name = ctx.unique_name("sim2real-ps-")[:32]

    def create(duration):
        return lambda: sso.create_permission_set(
            InstanceArn=instance_arn, Name=name, SessionDuration=duration,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    # A duration with no leading P, and one whose T is followed by no digit.
    for bad in ("1H", "PT"):
        got = _refusal(create(bad))
        assert got == ("ValidationException", _OFF_PATTERN), f"SessionDuration {bad!r}: {got!r}"

    # Legal neighbours clear the pattern and reach the restriction on account instances.
    for legal in ("PT1H", "PT12H"):
        got = _refusal(create(legal))
        assert got == ("ValidationException", _ACCOUNT_INSTANCE), f"SessionDuration {legal!r}: {got!r}"

    described = sso.describe_instance(InstanceArn=instance_arn)
    assert described["Status"] == "ACTIVE", f"instance status after the refusals: {described['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
