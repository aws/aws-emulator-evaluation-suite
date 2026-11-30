"""update-input-security-group-replaces-whitelist-and-keeps-tags."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-input-security-group-replaces-whitelist-and-keeps-tags"
GROUP = "config-round-trip"
SERVICES = ["medialive"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateInputSecurityGroup replaces the allowed CIDR rules wholesale rather than merging them,
    and leaves the stored tags alone even when the request carries a Tags member; tags change
    only through CreateTags/DeleteTags."""
    ml = ctx.client("medialive")
    marker = ctx.unique_name("sim2real-ml-")
    sg = _security_group(ctx, ["10.0.0.0/8"], tags={"sim2real": marker})

    resp = ml.update_input_security_group(
        InputSecurityGroupId=sg["Id"], Tags={"via-update": "x"},
        WhitelistRules=[{"Cidr": "192.168.0.0/24"}, {"Cidr": "172.16.0.0/12"}])["SecurityGroup"]
    want = ["192.168.0.0/24", "172.16.0.0/12"]
    assert [r["Cidr"] for r in resp["WhitelistRules"]] == want, f"the update answered {resp!r}"
    got = ml.describe_input_security_group(InputSecurityGroupId=sg["Id"])
    assert [r["Cidr"] for r in got["WhitelistRules"]] == want, (
        f"the whitelist reads {got['WhitelistRules']!r}; the update should have REPLACED it"
    )
    tags_now = (got["Tags"], ml.list_tags_for_resource(ResourceArn=sg["Arn"])["Tags"])
    assert tags_now == ({"sim2real": marker}, {"sim2real": marker}), (
        f"the update's Tags member changed the stored tags: {tags_now!r}"
    )

    ml.create_tags(ResourceArn=sg["Arn"], Tags={"via-create-tags": "y"})
    tagged = ml.list_tags_for_resource(ResourceArn=sg["Arn"])["Tags"]
    assert tagged == {"sim2real": marker, "via-create-tags": "y"}, f"CreateTags gave {tagged!r}"


_TEARDOWN_DEADLINE_S = 300


def _delete_until_gone(what: str, delete, describe) -> None:
    """Delete, retrying ConflictException (a dependent is still being torn down) to a deadline,
    then wait until describe() reports DELETED. A failed or non-converging delete raises."""
    deadline = time.monotonic() + _TEARDOWN_DEADLINE_S
    while True:
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"{what}: still {code} after {_TEARDOWN_DEADLINE_S}s") from exc
        time.sleep(3)
    while True:
        try:
            state = describe()["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state == "DELETED":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never reached DELETED; last saw {state!r}")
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
