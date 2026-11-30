"""origin-access-control-rename-to-a-taken-name-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-access-control-rename-to-a-taken-name-rejected"
GROUP = "origin-access-control"
SERVICES = ["cloudfront"]

_NAME_TAKEN = "An origin access control with the same name already exists."
_NOT_FOUND = "The specified origin access control does not exist."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming an OAC through UpdateOriginAccessControl to a name another OAC holds is refused and
    leaves it unchanged under its ETag; once the holder is deleted the identical rename succeeds."""
    cf = ctx.client("cloudfront")
    holder_name = ctx.unique_name("sim2real-cf-oac-a-")
    mover_name = ctx.unique_name("sim2real-cf-oac-b-")
    holder = _create_oac(ctx, cf, holder_name)
    mover = _create_oac(ctx, cf, mover_name)

    before = cf.get_origin_access_control(Id=mover)
    etag = before["ETag"]
    renamed = {**before["OriginAccessControl"]["OriginAccessControlConfig"], "Name": holder_name}

    code, message = _error(lambda: cf.update_origin_access_control(
        Id=mover, IfMatch=etag, OriginAccessControlConfig=renamed))
    assert (code, message) == ("OriginAccessControlAlreadyExists", _NAME_TAKEN), (
        f"renaming onto a taken name returned {code!r}: {message!r}"
    )
    after = cf.get_origin_access_control(Id=mover)
    assert after["OriginAccessControl"]["OriginAccessControlConfig"]["Name"] == mover_name, (
        f"the refused rename changed the name to "
        f"{after['OriginAccessControl']['OriginAccessControlConfig']['Name']!r}"
    )
    assert after["ETag"] == etag, "the refused rename advanced the ETag"

    cf.delete_origin_access_control(Id=holder, IfMatch=cf.get_origin_access_control(Id=holder)["ETag"])
    code, message = _error(lambda: cf.get_origin_access_control(Id=holder))
    assert (code, message) == ("NoSuchOriginAccessControl", _NOT_FOUND), (
        f"the deleted holder still reads: {code!r}: {message!r}"
    )

    done = cf.update_origin_access_control(Id=mover, IfMatch=etag, OriginAccessControlConfig=renamed)
    assert done["ETag"] != etag, "the accepted rename kept the old ETag"
    named = [o["Id"] for o in _all_oacs(cf) if o["Name"] == holder_name]
    assert named == [mover], f"OACs now named after the freed name: {len(named)}, expected only the renamed one"


def _create_oac(ctx, cf, name: str) -> str:
    """An S3 origin access control that always signs with SigV4; its delete is registered at once."""
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": name, "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always", "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(lambda: _drop_oac(cf, oac_id))
    return oac_id


def _drop_oac(cf, oac_id: str) -> None:
    """Delete one OAC; only its own not-found code means it is already gone, anything else raises."""
    try:
        etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
        cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchOriginAccessControl":
            return
        raise


def _all_oacs(cf) -> list[dict]:
    """Every OAC summary in the account, following NextMarker."""
    out: list[dict] = []
    kwargs: dict = {}
    while True:
        lst = cf.list_origin_access_controls(**kwargs)["OriginAccessControlList"]
        out.extend(lst.get("Items") or [])
        if not lst.get("IsTruncated"):
            return out
        kwargs["Marker"] = lst["NextMarker"]


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
