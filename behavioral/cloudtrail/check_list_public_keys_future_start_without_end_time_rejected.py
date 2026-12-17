"""list-public-keys-future-start-without-end-time-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-public-keys-future-start-without-end-time-rejected"
GROUP = "validation"
SERVICES = ["cloudtrail"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _prints(resp):
    return sorted(k["Fingerprint"] for k in resp["PublicKeyList"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPublicKeys with no EndTime ends its range at the current time, answering the same keys
    as EndTime set to now, and a StartTime an hour ahead with no EndTime is refused as starting
    after the current time.
    """
    ct = ctx.client("cloudtrail")
    now = datetime.datetime.now(datetime.timezone.utc)
    past = now - datetime.timedelta(days=1)

    implicit = ct.list_public_keys(StartTime=past)
    explicit = ct.list_public_keys(StartTime=past, EndTime=datetime.datetime.now(datetime.timezone.utc))
    assert _prints(implicit), f"no digest-signing key over the last day: {implicit['PublicKeyList']!r}"
    assert _prints(implicit) == _prints(explicit), (
        f"no EndTime gave {_prints(implicit)!r}; EndTime=now gave {_prints(explicit)!r}"
    )
    for key in implicit["PublicKeyList"]:
        assert key["ValidityStartTime"] <= datetime.datetime.now(datetime.timezone.utc), (
            f"a key valid only from {key['ValidityStartTime']!r} was returned for a range ending now"
        )

    current = ct.list_public_keys()
    assert set(_prints(current)) <= set(_prints(implicit)), (
        f"the current key {_prints(current)!r} is missing from the last day's {_prints(implicit)!r}"
    )

    ahead = now + datetime.timedelta(hours=1)
    code, msg = _refusal(lambda: ct.list_public_keys(StartTime=ahead))
    assert (code, msg) == (
        "InvalidTimeRangeException", "Invalid input parameter! Start time is after current time"
    ), (code, msg)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
