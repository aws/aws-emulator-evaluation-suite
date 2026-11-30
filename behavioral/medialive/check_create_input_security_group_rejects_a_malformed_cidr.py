"""create-input-security-group-rejects-a-malformed-cidr."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-input-security-group-rejects-a-malformed-cidr"
GROUP = "validation-rejected"
SERVICES = ["medialive"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An out-of-range CIDR prefix length (/33), syntactically valid as a string, is refused and
    creates nothing; no model-driven fixture can know /33 is invalid without asking the service.
    """
    ml = ctx.client("medialive")
    marker = ctx.unique_name("sim2real-ml-")

    code, message = _error(lambda: ml.create_input_security_group(
        WhitelistRules=[{"Cidr": "10.0.0.0/33"}], Tags={"sim2real": marker}))
    assert (code, message) == ("BadRequestException", "Every whitelist needs to have a valid IPv4 CIDR."), \
        f"a /33 whitelist rule raised {(code, message)!r}"

    def tagged():
        return [g["Id"] for g in _all(ctx, "list_input_security_groups", "InputSecurityGroups")
                if (g.get("Tags") or {}).get("sim2real") == marker]

    assert tagged() == [], f"the refused group exists anyway: {tagged()!r}"

    sg = _security_group(ctx, ["10.0.0.0/32"], tags={"sim2real": marker})
    assert tagged() == [sg["Id"]], f"the control group is not findable by its tag: {tagged()!r}"


_TEARDOWN_DEADLINE_S = 300


def _error(fn) -> tuple[str, str]:
    """(error code, message) fn() raises. RAISES when the call succeeds: an emulator accepting what
    real AWS refuses is the signal."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS refuses it. Response: {resp!r}")


def _delete_until_gone(what: str, delete, describe) -> None:
    """Delete, retrying ConflictException (a dependent is still being torn down) to a deadline,
    then wait until describe() reports DELETED. A failed delete raises."""
    deadline = time.monotonic() + _TEARDOWN_DEADLINE_S
    while True:
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or time.monotonic() >= deadline:
                raise
        time.sleep(3)
    while True:
        try:
            if describe()["State"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never reached DELETED within {_TEARDOWN_DEADLINE_S}s")
        time.sleep(2)


def _security_group(ctx, cidrs, tags=None) -> dict:
    ml = ctx.client("medialive")
    kwargs = {"WhitelistRules": [{"Cidr": c} for c in cidrs]}
    if tags:
        kwargs["Tags"] = tags
    sg = ml.create_input_security_group(**kwargs)["SecurityGroup"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        f"input security group {sg['Id']}",
        lambda: ml.delete_input_security_group(InputSecurityGroupId=sg["Id"]),
        lambda: ml.describe_input_security_group(InputSecurityGroupId=sg["Id"])))
    return sg


def _all(ctx, op: str, key: str) -> list:
    """Every item of a paginated MediaLive List*. The account is shared; page one is not the answer."""
    out = []
    for page in ctx.client("medialive").get_paginator(op).paginate():
        out.extend(page.get(key) or [])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
