"""directory-bucket-name-naming-another-zone-than-its-location-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-name-naming-another-zone-than-its-location-rejected"
GROUP = "directory-bucket"
SERVICES = ["s3"]

# Availability Zone IDs that host directory buckets (region-pinned data, as listed on
# https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-Endpoints.html); zone IDs
# are the same in every account, unlike zone names.
_DIRECTORY_ZONES = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
}


def _refusal(fn):
    """The (Code, Message) a refused call raises; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_s(ctx, cap_s: float) -> float:
    """cap_s, shortened to the check's remaining time less a margin, never below 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _zone_config(zone: str) -> dict:
    return {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
    }


def _delete_directory_bucket(control, name: str) -> None:
    try:
        control.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _listed(control, prefix: str) -> list:
    names = []
    token = None
    while True:
        kwargs = {"ContinuationToken": token} if token else {}
        page = control.list_directory_buckets(**kwargs)
        names += [b["Name"] for b in page.get("Buckets", []) if b["Name"].startswith(prefix)]
        token = page.get("ContinuationToken")
        if not token:
            return sorted(names)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket refuses a directory bucket whose name carries a zone ID other than the zone in
    its Location, creating nothing; the name carrying the Location's own zone ID is created.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    zones = _DIRECTORY_ZONES.get(ctx.region)
    assert zones, f"no directory-bucket Availability Zone IDs are listed for {ctx.region!r}"
    home, other = zones[0], zones[1]
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    base = ctx.unique_name("sim2real-dirzone-").lower()

    mismatched = f"{base}--{other}--x-s3"
    # Registered first so a wrongly accepted create is still deleted.
    ctx.on_cleanup(lambda: _delete_directory_bucket(control, mismatched))
    got = _refusal(
        lambda: control.create_bucket(Bucket=mismatched, CreateBucketConfiguration=_zone_config(home))
    )
    assert got == (
        "InvalidRequest",
        "Invalid Name value for Location configuration.",
    ), f"a name naming {other!r} with Location {home!r} was answered with {got!r}"
    assert _listed(control, base) == [], "the refused create left a directory bucket behind"

    # The legal neighbour: the name names the Location's own zone.
    matched = f"{base}--{home}--x-s3"
    control.create_bucket(Bucket=matched, CreateBucketConfiguration=_zone_config(home))
    ctx.on_cleanup(lambda: _delete_directory_bucket(control, matched))
    control.head_bucket(Bucket=matched)
    # The listing converges on the new bucket; poll it rather than read once.
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        seen = _listed(control, base)
        if seen == [matched] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == [matched], f"directory buckets under the base name are {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
