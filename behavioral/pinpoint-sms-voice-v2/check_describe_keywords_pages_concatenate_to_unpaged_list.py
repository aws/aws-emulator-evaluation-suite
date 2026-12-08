"""describe-keywords-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-keywords-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["pinpoint-sms-voice-v2"]

_PHONE_ID = re.compile(r"^phone-[a-z0-9]+$")
_POOL_ID = re.compile(r"^pool-[a-z0-9]+$")
_OWN_KEYWORDS = {
    "S2RALPHA": "Alpha reply text",
    "S2RBRAVO": "Bravo reply text",
    "S2RCHARLIE": "Charlie reply text",
    "S2RDELTA": "Delta reply text",
}


def _poll(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _phone_status(sms, phone_id: str) -> str:
    return sms.describe_phone_numbers(PhoneNumberIds=[phone_id])["PhoneNumbers"][0]["Status"]


def _pool_status(sms, pool_id: str) -> str:
    try:
        return sms.describe_pools(PoolIds=[pool_id])["Pools"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_pool(sms, pool_id: str, budget_s: float) -> None:
    try:
        sms.delete_pool(PoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _pool_status(sms, pool_id), lambda s: s in ("GONE", "DELETED"),
          f"pool {pool_id} deletion", budget_s)


def _release_number(sms, phone_id: str, budget_s: float) -> None:
    """Release once the number no longer reads as a pool member; the association clears late."""
    def pool_of():
        try:
            return sms.describe_phone_numbers(PhoneNumberIds=[phone_id])["PhoneNumbers"][0].get(
                "PoolId", "")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return ""
            raise

    _poll(pool_of, lambda p: not p, f"number {phone_id} leaving its pool", budget_s)
    try:
        sms.release_phone_number(PhoneNumberId=phone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _keywords(sms, pool_id: str, page_size: int | None):
    pages = []
    kwargs = {"OriginationIdentity": pool_id}
    if page_size is not None:
        kwargs["MaxResults"] = page_size
    while True:
        resp = sms.describe_keywords(**kwargs)
        pages.append(resp["Keywords"])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) < 40, f"paging did not end after {len(pages)} pages"
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Keywords read back one per page concatenate to exactly the unpaged list of a pool,
    with no keyword twice, and every keyword put on the pool carries its message and action.

    Reference: https://docs.aws.amazon.com/pinpoint/latest/apireference_smsvoicev2/API_DescribeKeywords.html
    """
    sms = ctx.client("pinpoint-sms-voice-v2")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    phone = sms.request_phone_number(
        IsoCountryCode="US", MessageType="TRANSACTIONAL", NumberCapabilities=["SMS"],
        NumberType="SIMULATOR", DeletionProtectionEnabled=False, Tags=tag,
    )
    phone_id = phone["PhoneNumberId"]
    ctx.on_cleanup(lambda: _release_number(sms, phone_id, 120.0))
    assert _PHONE_ID.match(phone_id), f"PhoneNumberId has shape {phone_id!r}"
    _poll(lambda: _phone_status(sms, phone_id), lambda s: s == "ACTIVE",
          "simulator number activation", min(300.0, ctx.time_left() - 120))

    pool = sms.create_pool(
        OriginationIdentity=phone_id, IsoCountryCode="US", MessageType="TRANSACTIONAL",
        DeletionProtectionEnabled=False, Tags=tag,
    )
    pool_id = pool["PoolId"]
    ctx.on_cleanup(lambda: _delete_pool(sms, pool_id, 120.0))
    assert _POOL_ID.match(pool_id), f"PoolId has shape {pool_id!r}"
    _poll(lambda: _pool_status(sms, pool_id), lambda s: s == "ACTIVE",
          "pool activation", min(300.0, ctx.time_left() - 120))

    for word, message in _OWN_KEYWORDS.items():
        put = sms.put_keyword(OriginationIdentity=pool_id, Keyword=word, KeywordMessage=message,
                              KeywordAction="AUTOMATIC_RESPONSE")
        assert (put["Keyword"], put["KeywordMessage"]) == (word, message), (
            f"PutKeyword echoed {put['Keyword']!r}/{put['KeywordMessage']!r}"
        )

    unpaged = _keywords(sms, pool_id, None)
    assert len(unpaged) == 1, f"an unpaged read of a small pool took {len(unpaged)} pages"
    full = [k["Keyword"] for k in unpaged[0]]

    paged = _keywords(sms, pool_id, 1)
    filled = [len(p) for p in paged if p]
    assert filled == [1] * len(full), (
        f"MaxResults=1 returned non-empty page sizes {filled!r}, expected {len(full)} pages of one"
    )
    concatenated = [k["Keyword"] for p in paged for k in p]
    assert len(concatenated) == len(set(concatenated)), (
        f"paged read returned a keyword twice: {concatenated!r}"
    )
    assert sorted(concatenated) == sorted(full), (
        f"paged keywords {sorted(concatenated)!r} differ from unpaged {sorted(full)!r}"
    )

    by_word = {k["Keyword"]: k for p in paged for k in p}
    own = {w: (by_word[w]["KeywordMessage"], by_word[w]["KeywordAction"])
           for w in _OWN_KEYWORDS if w in by_word}
    expected = {w: (m, "AUTOMATIC_RESPONSE") for w, m in _OWN_KEYWORDS.items()}
    assert own == expected, f"own keywords read back as {own!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
