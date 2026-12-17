"""ipam-verification-token-not-after-is-14-days-after-creation."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-verification-token-not-after-is-14-days-after-creation"
GROUP = "ipam"
SERVICES = ["ec2"]

_LIFETIME = timedelta(days=14)
_SLACK = timedelta(minutes=10)
_TOKEN_GONE = "InvalidIpamExternalResourceVerificationTokenId.NotFound"


def _teardown(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, cap_s: float = 300.0):
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    end = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(2.0)


def _ipam_state(ec2, ipam_id: str) -> str | None:
    try:
        found = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamId.NotFound":
            return None
        raise
    return found[0]["State"] if found else None


def _drop_ipam(ctx, ec2, ipam_id: str) -> None:
    _teardown(lambda: ec2.delete_ipam(IpamId=ipam_id, Cascade=True), "InvalidIpamId.NotFound")()
    _until(ctx, lambda: _ipam_state(ec2, ipam_id), lambda s: s in (None, "delete-complete"),
           f"IPAM {ipam_id} to be deleted", cap_s=240.0)


def _token(ec2, token_id: str) -> dict | None:
    """The token, or None once DescribeIpamExternalResourceVerificationTokens no longer knows it."""
    try:
        found = ec2.describe_ipam_external_resource_verification_tokens(
            IpamExternalResourceVerificationTokenIds=[token_id]
        )["IpamExternalResourceVerificationTokens"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _TOKEN_GONE:
            return None
        raise
    return found[0] if found else None


def _issue(ec2, ipam_id: str, label: str) -> tuple[dict, datetime, datetime]:
    """A new token with the wall-clock instants bracketing its creation."""
    before = datetime.now(timezone.utc)
    made = ec2.create_ipam_external_resource_verification_token(
        IpamId=ipam_id,
        TagSpecifications=[{
            "ResourceType": "ipam-external-resource-verification-token",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}],
        }],
    )["IpamExternalResourceVerificationToken"]
    return made, before, datetime.now(timezone.utc)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """A verification token carries a name and value unique to it, is valid, and its NotAfter is
    14 days after it is created; reads return the same name, value and expiry, and deleting one
    token leaves another intact.

    Reference: https://docs.aws.amazon.com/vpc/latest/ipam/tutorials-byoip-ipam-domain-verification-methods.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ipamtok-")
    ipam_id = ec2.create_ipam(
        Description=label,
        OperatingRegions=[{"RegionName": ctx.region}],
        Tier="free",
        TagSpecifications=[{"ResourceType": "ipam",
                            "Tags": [{"Key": "sim2real", "Value": CHECK},
                                     {"Key": "Name", "Value": label}]}],
    )["Ipam"]["IpamId"]
    ctx.on_cleanup(lambda: _drop_ipam(ctx, ec2, ipam_id))
    _until(ctx, lambda: _ipam_state(ec2, ipam_id), lambda s: s == "create-complete",
           f"IPAM {ipam_id} to finish creating")

    first, before, after = _issue(ec2, ipam_id, label)
    first_id = first["IpamExternalResourceVerificationTokenId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_ipam_external_resource_verification_token(
            IpamExternalResourceVerificationTokenId=first_id), _TOKEN_GONE))
    assert first_id.startswith("ipam-ext-res-ver-token-"), f"token id has shape {first_id!r}"
    assert (first["IpamId"], first["IpamRegion"], first["Status"]) == (
        ipam_id, ctx.region, "valid"), (
        f"a new token should name its IPAM and Region and be valid: {first!r}"
    )
    assert first["TokenName"] and first["TokenValue"], (
        f"a new token should carry a TokenName and a TokenValue: {first!r}"
    )
    expiry = first["NotAfter"]
    assert before + _LIFETIME - _SLACK <= expiry <= after + _LIFETIME + _SLACK, (
        f"NotAfter {expiry.isoformat()} is not 14 days after the token was created between "
        f"{before.isoformat()} and {after.isoformat()}"
    )

    second, _, _ = _issue(ec2, ipam_id, label)
    second_id = second["IpamExternalResourceVerificationTokenId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_ipam_external_resource_verification_token(
            IpamExternalResourceVerificationTokenId=second_id), _TOKEN_GONE))
    assert second_id != first_id, f"two creates returned the same token id {first_id!r}"
    assert second["TokenName"] != first["TokenName"], (
        f"two tokens share the TokenName {first['TokenName']!r}"
    )
    assert second["TokenValue"] != first["TokenValue"], "two tokens share one TokenValue"

    read = _until(ctx, lambda: _token(ec2, first_id),
                  lambda t: t is not None and t["State"] == "create-complete",
                  f"token {first_id} to finish creating")
    assert (read["TokenName"], read["TokenValue"], read["NotAfter"], read["Status"]) == (
        first["TokenName"], first["TokenValue"], expiry, "valid"), (
        "a read should return the name, value and expiry the create returned, still valid; "
        f"got name {read['TokenName']!r}, expiry {read['NotAfter']!r}, status {read['Status']!r}"
    )

    ec2.delete_ipam_external_resource_verification_token(
        IpamExternalResourceVerificationTokenId=first_id)
    _until(ctx, lambda: _token(ec2, first_id),
           lambda t: t is None or t["State"] == "delete-complete",
           f"token {first_id} to finish deleting")
    kept = _until(ctx, lambda: _token(ec2, second_id),
                  lambda t: t is not None and t["State"] == "create-complete",
                  f"token {second_id} to finish creating")
    assert (kept["TokenName"], kept["TokenValue"], kept["Status"]) == (
        second["TokenName"], second["TokenValue"], "valid"), (
        f"deleting one token changed the other: status {kept['Status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
