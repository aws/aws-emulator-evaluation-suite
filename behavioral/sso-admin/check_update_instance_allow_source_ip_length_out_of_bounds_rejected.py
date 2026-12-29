"""update-instance-allow-source-ip-length-out-of-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-instance-allow-source-ip-length-out-of-bounds-rejected"
GROUP = "validation-rejected"
SERVICES = ["sso-admin"]

_INSTANCE_ARN = re.compile(r"arn:aws(?:-[a-z]{1,5}){0,3}:sso:::instance/((?:sso)?ins-[a-zA-Z0-9-.]{16})")

_CIDR_PATTERN = (
    r"((([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])"
    r"(\/(3[0-2]|[1-2][0-9]|[0-9]))?|(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:"
    r"|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}"
    r"|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}"
    r"|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(:[0-9a-fA-F]{1,4}){1,6}"
    r"|:((:[0-9a-fA-F]{1,4}){1,7}|:))(\/(12[0-8]|1[0-1][0-9]|[1-9][0-9]|[0-9]))?)"
)
_ENTRY_REFUSED = (
    "Value of input 'networkConfiguration.allowSourceIps' failed to satisfy constraint: "
    "Member must satisfy constraint: [Member must have length less than or equal to 43, "
    "Member must have length greater than or equal to 2, "
    f"Member must satisfy regular expression pattern: {_CIDR_PATTERN}]"
)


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


def _absent_instance_refusal(caller: str, arn: str) -> tuple:
    """What UpdateInstance answers, once validation passes, for an instance that does not exist."""
    return ("AccessDeniedException", (
        f"User: {caller} is not authorized to perform: sso:UpdateInstance on resource: {arn} because the "
        "resource does not exist in this Region, no resource-based policies allow access, or a "
        "resource-based policy explicitly denies access because no resource-based policy allows the "
        "sso:UpdateInstance action"
    ))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """UpdateInstance refuses an AllowSourceIps entry under 2 or over 43 characters with
    ValidationException and the instance keeps no network configuration; the 2- and 43-character
    edges pass validation and, on an absent instance, meet the missing-resource refusal.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_UpdateInstance.html
    """
    sso = ctx.client("sso-admin", config=Config(parameter_validation=False))
    instance_arn = _fresh_instance(ctx, sso, "netip")
    before = sso.describe_instance(InstanceArn=instance_arn)
    assert (before.get("InstanceArn"), before.get("Status")) == (instance_arn, "ACTIVE"), (
        f"new instance described as status {before.get('Status')!r}, "
        f"same InstanceArn: {before.get('InstanceArn') == instance_arn}"
    )
    # A new instance carries no network configuration.
    assert "NetworkConfigurationDetails" not in before, (
        f"new instance has a network configuration: {before.get('NetworkConfigurationDetails')!r}"
    )

    # 44 characters: the longest IPv6 CIDR plus one more prefix digit; and 1 character.
    too_long = "2001:0db8:0000:0000:0000:0000:0000:0001/1280"
    assert len(too_long) == 44, len(too_long)
    for entry in (too_long, "0"):
        got = _refusal(lambda e=entry: sso.update_instance(
            InstanceArn=instance_arn,
            NetworkConfiguration={"VpceAccessRequired": False, "AllowSourceIps": [e]},
        ))
        assert got == ("ValidationException", _ENTRY_REFUSED), f"AllowSourceIps [{entry!r}]: {got!r}"

    # The legal edges, 2 and 43 characters, pass validation; sent only to an instance that does not
    # exist, they reach the missing-resource refusal instead.
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = instance_arn.split(":", 2)[1]
    absent = f"arn:{partition}:sso:::instance/ssoins-{'0' * 16}"
    longest = too_long[:-1]
    assert len(longest) == 43, len(longest)
    for entry in ("::", longest):
        got = _refusal(lambda e=entry: sso.update_instance(
            InstanceArn=absent,
            NetworkConfiguration={"VpceAccessRequired": False, "AllowSourceIps": [e]},
        ))
        assert got == _absent_instance_refusal(caller, absent), f"AllowSourceIps [{entry!r}] on an absent instance: {got!r}"

    after = sso.describe_instance(InstanceArn=instance_arn)
    assert after["Status"] == "ACTIVE", f"instance status after the refusals: {after['Status']!r}"
    assert "NetworkConfigurationDetails" not in after, (
        f"a refused update left a network configuration: {after.get('NetworkConfigurationDetails')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
