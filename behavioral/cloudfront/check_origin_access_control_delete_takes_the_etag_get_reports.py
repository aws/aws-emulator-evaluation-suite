"""origin-access-control-delete-takes-the-etag-get-reports."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-access-control-delete-takes-the-etag-get-reports"
GROUP = "etag-concurrency"
SERVICES = ["cloudfront"]

_PRECONDITION = (
    "The request failed because it didn't meet the preconditions in one or more request-header fields."
)
_MISSING = "The specified origin access control does not exist."


def _config(name: str, description: str) -> dict:
    return {
        "Name": name,
        "Description": description,
        "SigningProtocol": "sigv4",
        "SigningBehavior": "always",
        "OriginAccessControlOriginType": "s3",
    }


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {answer!r}")


def _remove_if_present(cf, oac_id: str) -> None:
    """Delete the control with the version Get reports now; already gone is fine."""
    try:
        current = cf.get_origin_access_control(Id=oac_id)["ETag"]
        cf.delete_origin_access_control(Id=oac_id, IfMatch=current)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
            raise


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After an update, GetOriginAccessControl reports the version that DeleteOriginAccessControl
    takes as IfMatch: the create's superseded ETag is refused and leaves the control in place.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_DeleteOriginAccessControl.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-oacget-")

    made = cf.create_origin_access_control(OriginAccessControlConfig=_config(name, "first"))
    oac_id = made["OriginAccessControl"]["Id"]
    ctx.on_cleanup(lambda i=oac_id: _remove_if_present(cf, i))
    first_etag = made["ETag"]
    assert isinstance(oac_id, str) and oac_id.isalnum() and oac_id.isupper(), (
        f"the control id is not an upper-case alphanumeric id: {oac_id!r}"
    )

    changed = cf.update_origin_access_control(
        Id=oac_id, IfMatch=first_etag, OriginAccessControlConfig=_config(name, "second")
    )
    assert changed["ETag"] != first_etag, "UpdateOriginAccessControl kept the create's ETag"

    got = cf.get_origin_access_control(Id=oac_id)
    reported = got["ETag"]
    assert reported == changed["ETag"], (
        f"Get reports ETag {reported!r}, not the version the update returned {changed['ETag']!r}"
    )
    via_config = cf.get_origin_access_control_config(Id=oac_id)["ETag"]
    assert via_config == reported, f"GetOriginAccessControlConfig reports {via_config!r}, Get {reported!r}"

    stale = _refused(lambda: cf.delete_origin_access_control(Id=oac_id, IfMatch=first_etag))
    assert stale == ("PreconditionFailed", _PRECONDITION), f"delete with the superseded ETag: {stale!r}"
    kept = cf.get_origin_access_control(Id=oac_id)
    assert kept["OriginAccessControl"]["OriginAccessControlConfig"]["Description"] == "second", (
        f"the refused delete changed the control: {kept['OriginAccessControl']!r}"
    )
    assert kept["ETag"] == reported, f"the refused delete moved the ETag to {kept['ETag']!r}"

    cf.delete_origin_access_control(Id=oac_id, IfMatch=kept["ETag"])
    after = _refused(lambda: cf.get_origin_access_control(Id=oac_id))
    assert after == ("NoSuchOriginAccessControl", _MISSING), f"Get after the delete: {after!r}"
    repeat = _refused(lambda: cf.delete_origin_access_control(Id=oac_id, IfMatch=kept["ETag"]))
    assert repeat == ("NoSuchOriginAccessControl", _MISSING), f"a second delete: {repeat!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
