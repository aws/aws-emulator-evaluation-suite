"""oac-name-reuse-rejected-and-first-survives."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oac-name-reuse-rejected-and-first-survives"
GROUP = "origin-access-control"
SERVICES = ["cloudfront"]

_NAME_TAKEN = "An origin access control with the same name already exists."


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Name uniqueness is keyed on Name alone, not on (Name, OriginAccessControlOriginType).

    A second OAC under a taken name is refused even with a different OriginAccessControlOriginType,
    leaving the holder's own type unchanged; freeing the name lets the other type succeed.
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cf-oac-")
    first = _create_oac(ctx, cf, name, origin_type="s3")

    code, message = _error(lambda: cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": name, "OriginAccessControlOriginType": "mediapackagev2",
        "SigningBehavior": "always", "SigningProtocol": "sigv4"}))
    assert (code, message) == ("OriginAccessControlAlreadyExists", _NAME_TAKEN), (
        f"a duplicate name with a different OriginAccessControlOriginType returned "
        f"{code!r}: {message!r}, expected ('OriginAccessControlAlreadyExists', {_NAME_TAKEN!r})"
    )

    named = [o["Id"] for o in _all_oacs(cf) if o["Name"] == name]
    assert named == [first], f"the account lists OACs {named!r} named {name!r}, expected [{first!r}]"
    holder_type = cf.get_origin_access_control(Id=first)["OriginAccessControl"][
        "OriginAccessControlConfig"]["OriginAccessControlOriginType"]
    assert holder_type == "s3", (
        f"the refused cross-type duplicate changed the holder's OriginAccessControlOriginType to "
        f"{holder_type!r}, expected it to stay 's3'"
    )

    cf.delete_origin_access_control(Id=first, IfMatch=cf.get_origin_access_control(Id=first)["ETag"])
    second = _create_oac(ctx, cf, name, origin_type="mediapackagev2")
    reread = cf.get_origin_access_control(Id=second)["OriginAccessControl"]["OriginAccessControlConfig"]
    assert (reread["Name"], reread["OriginAccessControlOriginType"]) == (name, "mediapackagev2"), (
        f"once the holder was freed, the identical name under a different "
        f"OriginAccessControlOriginType read back {reread!r}"
    )


def _all_oacs(cf) -> list[dict]:
    out: list[dict] = []
    for page in cf.get_paginator("list_origin_access_controls").paginate():
        out.extend(page["OriginAccessControlList"].get("Items") or [])
    return out


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _create_oac(ctx, cf, name: str, *, origin_type: str) -> str:
    """An origin access control that signs every request with SigV4, with its cleanup."""
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": name,
        "OriginAccessControlOriginType": origin_type,
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]

    def _delete() -> None:
        try:
            cf.delete_origin_access_control(
                Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
                raise

    ctx.on_cleanup(_delete)
    return oac_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
