"""list-applications-provider-filter-length-out-of-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-provider-filter-length-out-of-bounds-rejected"
GROUP = "validation-rejected"
SERVICES = ["sso-admin"]

_INSTANCE_ARN = re.compile(r"arn:aws(?:-[a-z]{1,5}){0,3}:sso:::instance/((?:sso)?ins-[a-zA-Z0-9-.]{16})")

_PROVIDER_PREFIX = "arn:aws:sso::aws:applicationProvider/"
_TOO_LONG = (
    "Value of input 'filter.applicationProvider' failed to satisfy constraint: "
    "Member must have length less than or equal to 1224"
)
_TOO_SHORT = (
    "Value of input 'filter.applicationProvider' failed to satisfy constraint: "
    r"Member must satisfy regular expression pattern: arn:aws(-[a-z]{1,5}){0,3}:sso::aws:applicationProvider/[a-zA-Z0-9-/]+; "
    "Value of input 'filter.applicationProvider' failed to satisfy constraint: "
    "Member must have length greater than or equal to 10"
)
_PATTERN_ONLY = (
    "Value of input 'filter.applicationProvider' failed to satisfy constraint: "
    r"Member must satisfy regular expression pattern: arn:aws(-[a-z]{1,5}){0,3}:sso::aws:applicationProvider/[a-zA-Z0-9-/]+"
)


def _app_arns(sso, instance_arn: str, provider: str) -> set:
    arns, token = set(), None
    while True:
        kwargs = {"InstanceArn": instance_arn, "Filter": {"ApplicationProvider": provider}}
        page = sso.list_applications(**kwargs, **({"NextToken": token} if token else {}))
        arns.update(a["ApplicationArn"] for a in page.get("Applications", []))
        token = page.get("NextToken")
        if not token:
            return arns


def _drop_application(sso, arn: str) -> None:
    try:
        sso.delete_application(ApplicationArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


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
    """ListApplications takes a Filter.ApplicationProvider of up to 1224 characters and refuses 1225
    with the length message; 9 characters report the pattern and the 10-character minimum, 10 the
    pattern alone; the filter keeps an application of the named provider and drops it under another.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_ListApplications.html
    """
    sso = ctx.client("sso-admin", config=Config(parameter_validation=False))
    instance_arn = _fresh_instance(ctx, sso, "appflt")
    custom = _PROVIDER_PREFIX + "custom"
    app_arn = sso.create_application(
        InstanceArn=instance_arn, ApplicationProviderArn=custom,
        Name=ctx.unique_name("sim2real-app-"), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ApplicationArn"]
    ctx.on_cleanup(lambda a=app_arn: _drop_application(sso, a))
    instance_id = _INSTANCE_ARN.fullmatch(instance_arn).group(1)
    app_shape = re.compile(
        rf"arn:aws(?:-[a-z]{{1,5}}){{0,3}}:sso::{ctx.account}:application/{re.escape(instance_id)}/apl-[a-zA-Z0-9]{{16}}"
    )
    assert app_shape.fullmatch(app_arn), f"ApplicationArn is not this account's application under the instance ({len(app_arn)} characters)"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90.0)))
    while app_arn not in _app_arns(sso, instance_arn, custom):
        assert time.monotonic() < deadline, "the application never listed under its own provider filter"
        time.sleep(2)

    at_limit = _PROVIDER_PREFIX + "a" * (1224 - len(_PROVIDER_PREFIX))
    assert len(at_limit) == 1224, len(at_limit)
    at_limit_page = sso.list_applications(InstanceArn=instance_arn, Filter={"ApplicationProvider": at_limit})
    assert at_limit_page.get("Applications") == [], (
        f"a 1224-character filter naming another provider returned {len(at_limit_page.get('Applications') or [])} "
        f"application(s), Applications present: {'Applications' in at_limit_page}"
    )

    got = _refusal(lambda: sso.list_applications(
        InstanceArn=instance_arn, Filter={"ApplicationProvider": at_limit + "a"}))
    assert got == ("ValidationException", _TOO_LONG), f"1225-character provider filter: {got!r}"

    short = _PROVIDER_PREFIX[:9]
    got = _refusal(lambda: sso.list_applications(
        InstanceArn=instance_arn, Filter={"ApplicationProvider": short}))
    assert got == ("ValidationException", _TOO_SHORT), f"9-character provider filter: {got!r}"

    # Ten characters meet the minimum length, so only the ARN pattern is reported.
    got = _refusal(lambda: sso.list_applications(
        InstanceArn=instance_arn, Filter={"ApplicationProvider": _PROVIDER_PREFIX[:10]}))
    assert got == ("ValidationException", _PATTERN_ONLY), f"10-character provider filter: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
