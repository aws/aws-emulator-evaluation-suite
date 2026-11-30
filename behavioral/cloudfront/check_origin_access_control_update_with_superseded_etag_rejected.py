"""origin-access-control-update-with-superseded-etag-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-access-control-update-with-superseded-etag-rejected"
GROUP = "origin-access-control"
SERVICES = ["cloudfront"]

#: CloudFront's control plane is global and answers only in us-east-1.
CLOUDFRONT_REGION = "us-east-1"
_PRECONDITION_FAILED = (
    "The request failed because it didn't meet the preconditions in one or more request-header fields."
)


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """An OAC update carrying the ETag a previous update superseded is refused and changes nothing.

    Optimistic concurrency is a relationship between two writes; one envelope cannot show it, so the
    first update (current ETag) is the positive control and the second (now-stale) is the negative.
    """
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    name = ctx.unique_name("sim2real-cfmt-se-").lower()
    oac_id = _create_oac(ctx, cf, name)
    base = {"Name": name, "OriginAccessControlOriginType": "s3",
            "SigningBehavior": "always", "SigningProtocol": "sigv4"}
    stale = cf.get_origin_access_control(Id=oac_id)["ETag"]

    cf.update_origin_access_control(Id=oac_id, IfMatch=stale,
                                    OriginAccessControlConfig={**base, "SigningBehavior": "never"})
    code, message = _error(lambda: cf.update_origin_access_control(
        Id=oac_id, IfMatch=stale, OriginAccessControlConfig={**base, "SigningBehavior": "no-override"}))
    assert (code, message) == ("PreconditionFailed", _PRECONDITION_FAILED), (
        f"an update with a superseded ETag was refused with {code!r}: {message!r}"
    )
    behavior = cf.get_origin_access_control(Id=oac_id)["OriginAccessControl"][
        "OriginAccessControlConfig"]["SigningBehavior"]
    assert behavior == "never", f"the refused update changed SigningBehavior to {behavior!r}"


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _create_oac(ctx, cf, name: str) -> str:
    """An S3 origin access control that signs every request with SigV4, with its cleanup."""
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": name,
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]

    def _delete() -> None:
        try:
            cf.delete_origin_access_control(
                Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchOriginAccessControl":
                return
            raise

    ctx.on_cleanup(_delete)
    return oac_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
