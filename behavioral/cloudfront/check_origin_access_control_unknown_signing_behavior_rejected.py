"""origin-access-control-unknown-signing-behavior-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-access-control-unknown-signing-behavior-rejected"
GROUP = "origin-access-control"
SERVICES = ["cloudfront"]

#: CloudFront's control plane is global and answers only in us-east-1.
CLOUDFRONT_REGION = "us-east-1"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """An OAC with a SigningBehavior outside the enum is refused with MalformedXML and its exact
    message; the same name then accepts the modelled `always`, proving the refusal stored nothing.
    """
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    name = ctx.unique_name("sim2real-cfmt-sb-").lower()
    code, message = _error(lambda: cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": name, "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "sometimes", "SigningProtocol": "sigv4"}))
    assert code == "MalformedXML", (
        f"SigningBehavior 'sometimes' was refused with {code!r}, expected 'MalformedXML'"
    )
    expected_message = (
        "1 validation error detected: Value 'sometimes' at "
        "'originAccessControlConfig.signingBehavior' failed to satisfy constraint: "
        "Member must satisfy enum value set: [always-amz-auth, never, always, no-override]"
    )
    assert message == expected_message, f"unexpected MalformedXML message: {message!r}"
    # Positive control under the SAME name: proves the refused create stored nothing.
    oac_id = _create_oac(ctx, cf, name)
    cfg = cf.get_origin_access_control(Id=oac_id)["OriginAccessControl"]["OriginAccessControlConfig"]
    assert (cfg["Name"], cfg["SigningBehavior"]) == (name, "always"), (
        f"the control OAC reads {cfg!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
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
            if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
                raise

    ctx.on_cleanup(_delete)
    return oac_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
