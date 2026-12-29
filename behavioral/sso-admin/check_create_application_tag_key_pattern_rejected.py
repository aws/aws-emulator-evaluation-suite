"""create-application-tag-key-pattern-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-tag-key-pattern-rejected"
GROUP = "input-validation"
SERVICES = ["sso-admin"]

_PROVIDER = "arn:aws:sso::aws:applicationProvider/custom"
_TAG_PATTERN = "([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {out!r}")


def _instance_status(sso, arn):
    """The listed status of instance ``arn``, or None once it is no longer listed."""
    for page in sso.get_paginator("list_instances").paginate():
        for inst in page.get("Instances", []):
            if inst["InstanceArn"] == arn:
                return inst.get("Status")
    return None


def _drop_instance(sso, arn):
    """Delete the check's instance and wait until it is no longer listed, so another can be made."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while (status := _instance_status(sso, arn)) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still present after its delete, status {status!r}")
        time.sleep(2)


def _new_instance(ctx, sso):
    """An Identity Center account instance of this check's own, ACTIVE, deleted at cleanup."""
    name = ctx.unique_name("sim2real-idc-")
    for attempt in range(7):
        try:
            arn = sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceArn"]
            break
        except ClientError as exc:
            # A prior instance's service-linked role may still be deleting; AWS asks to retry.
            err = exc.response["Error"]
            left = ctx.time_left()
            if err["Code"] != "ConflictException" or "Service-linked role" not in err.get("Message", "") \
                    or attempt == 6 or (left is not None and left < 120):
                raise
        time.sleep(5 + 5 * attempt)
    ctx.on_cleanup(lambda a=arn: _drop_instance(sso, a))
    assert re.fullmatch(r"arn:aws:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}", arn), (
        f"CreateInstance returned an InstanceArn not of the documented form ({len(arn)} characters)"
    )
    left = ctx.time_left()
    cap = 150.0 if left is None else max(5.0, min(150.0, left - 60))
    deadline = time.monotonic() + cap
    while (status := _instance_status(sso, arn)) != "ACTIVE":
        assert status in ("CREATE_IN_PROGRESS", None), f"new instance reached status {status!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"new instance not ACTIVE within {cap}s, status {status!r}")
        time.sleep(2)
    return arn


def _delete_app(sso, arn):
    try:
        sso.delete_application(ApplicationArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_app_named(sso, instance_arn, name):
    """Delete any application called ``name``: one a refused create should never have made."""
    pages = sso.get_paginator("list_applications").paginate(InstanceArn=instance_arn)
    for arn in [a["ApplicationArn"] for page in pages for a in page.get("Applications", []) if a.get("Name") == name]:
        _delete_app(sso, arn)


def _app_names(sso, instance_arn):
    pages = sso.get_paginator("list_applications").paginate(InstanceArn=instance_arn)
    return {a.get("Name") for page in pages for a in page.get("Applications", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """CreateApplication refuses a tag key holding `#`, outside the tag key character set, with a
    pattern ValidationException and creates nothing, while the key with `-` in its place is
    accepted and listed on the new application."""
    sso = ctx.client("sso-admin")
    instance_arn = _new_instance(ctx, sso)

    refused_name = ctx.unique_name("sim2real-app-tagbad-")
    ctx.on_cleanup(lambda: _delete_app_named(sso, instance_arn, refused_name))
    code, msg = _refusal(
        lambda: sso.create_application(
            InstanceArn=instance_arn,
            ApplicationProviderArn=_PROVIDER,
            Name=refused_name,
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "cost#centre", "Value": "blue"}],
        )
    )
    assert code == "ValidationException", f"a tag key with '#' gave {code!r}: {msg!r}"
    expected = (
        "Value of input 'tags.2.member.key' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_TAG_PATTERN}"
    )
    assert msg == expected, f"refusal message was {msg!r}, expected {expected!r}"

    accepted_name = ctx.unique_name("sim2real-app-tagok-")
    app_arn = sso.create_application(
        InstanceArn=instance_arn,
        ApplicationProviderArn=_PROVIDER,
        Name=accepted_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "cost-centre", "Value": "blue"}],
    )["ApplicationArn"]
    ctx.on_cleanup(lambda a=app_arn: _delete_app(sso, a))
    instance_id = instance_arn.rsplit("/", 1)[-1]
    assert re.fullmatch(
        rf"arn:aws:sso::{ctx.account}:application/{re.escape(instance_id)}/apl-[a-zA-Z0-9]{{16}}", app_arn
    ), f"CreateApplication returned an ApplicationArn not of the documented form ({len(app_arn)} characters)"

    deadline = time.monotonic() + 60
    while True:
        pages = sso.get_paginator("list_tags_for_resource").paginate(ResourceArn=app_arn, InstanceArn=instance_arn)
        tags_seen = {t["Key"]: t["Value"] for page in pages for t in page.get("Tags", [])}
        if "cost-centre" in tags_seen or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert tags_seen.get("cost-centre") == "blue", f"tags on the accepted application were {tags_seen!r}"

    deadline = time.monotonic() + 60
    while accepted_name not in (names := _app_names(sso, instance_arn)):
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted application never listed; names were {sorted(names)!r}")
        time.sleep(2)
    assert refused_name not in names, "the refused CreateApplication left an application behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
