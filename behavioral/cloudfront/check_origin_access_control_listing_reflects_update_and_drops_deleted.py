"""origin-access-control-listing-reflects-update-and-drops-deleted."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-access-control-listing-reflects-update-and-drops-deleted"
GROUP = "origin-access-control"
SERVICES = ["cloudfront"]

_NOT_FOUND = "The specified origin access control does not exist."


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListOriginAccessControls shows an OAC's updated Description and SigningBehavior, not its create
    values, and drops it once deleted, after which a read and an update of the id are both not found."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cf-oac-")
    declared = {"Name": name, "Description": "sim2real v1", "OriginAccessControlOriginType": "s3",
                "SigningBehavior": "always", "SigningProtocol": "sigv4"}
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig=declared)["OriginAccessControl"]["Id"]
    ctx.on_cleanup(lambda: _drop_oac(cf, oac_id))

    etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
    changed = {**declared, "Description": "sim2real v2", "SigningBehavior": "no-override"}
    updated = cf.update_origin_access_control(Id=oac_id, IfMatch=etag, OriginAccessControlConfig=changed)

    rows = [o for o in _all_oacs(cf) if o["Id"] == oac_id]
    assert len(rows) == 1, f"ListOriginAccessControls holds {len(rows)} entries for the OAC, expected 1"
    summary = {k: rows[0].get(k) for k in changed}
    assert summary == changed, f"the listing shows {summary!r}, the update set {changed!r}"

    cf.delete_origin_access_control(Id=oac_id, IfMatch=updated["ETag"])
    left = [o["Id"] for o in _all_oacs(cf) if o["Id"] == oac_id or o["Name"] == name]
    assert left == [], f"the deleted OAC is still listed ({len(left)} entries)"
    code, message = _error(lambda: cf.get_origin_access_control(Id=oac_id))
    assert (code, message) == ("NoSuchOriginAccessControl", _NOT_FOUND), (
        f"GetOriginAccessControl of the deleted id returned {code!r}: {message!r}"
    )
    code, message = _error(lambda: cf.update_origin_access_control(
        Id=oac_id, IfMatch=updated["ETag"], OriginAccessControlConfig=changed))
    assert (code, message) == ("NoSuchOriginAccessControl", _NOT_FOUND), (
        f"UpdateOriginAccessControl of the deleted id returned {code!r}: {message!r}"
    )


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
