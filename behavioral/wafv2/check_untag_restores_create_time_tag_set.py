"""untag-restores-create-time-tag-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-restores-create-time-tag-set"
GROUP = "tagging"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE = "WAFNonexistentItemException"
BORN_WITH = {"sim2real": CHECK, "cost-centre": "cc-41", "tier": "edge"}
ADDED = {"rotation": "weekly", "audit": "pending"}


def _drop_pattern_set(waf, name, set_id):
    try:
        token = waf.get_regex_pattern_set(Name=name, Scope=SCOPE, Id=set_id)["LockToken"]
        waf.delete_regex_pattern_set(Name=name, Scope=SCOPE, Id=set_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != GONE:
            raise


def _tag_map(waf, arn):
    """Every tag ListTagsForResource reports for ``arn``, following NextMarker to the last page."""
    found, marker = {}, None
    for _ in range(20):
        kw = {"ResourceARN": arn}
        if marker:
            kw["NextMarker"] = marker
        page = waf.list_tags_for_resource(**kw)
        info = page["TagInfoForResource"]
        assert info["ResourceARN"] == arn, f"tags were reported for {info['ResourceARN']!r}"
        for t in info.get("TagList", []):
            assert t["Key"] not in found, f"tag {t['Key']!r} was listed on two pages"
            found[t["Key"]] = t["Value"]
        marker = page.get("NextMarker")
        if not marker:
            return found
    raise AssertionError(f"ListTagsForResource kept paging past 20 pages; so far {found!r}")


def _until_tags(waf, arn, want):
    deadline = time.monotonic() + 60
    while True:
        got = _tag_map(waf, arn)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"tags are {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Untagging exactly the keys TagResource added returns ListTagsForResource to the very tag set
    the regex pattern set was created with.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-tagrestore-")
    created = waf.create_regex_pattern_set(
        Name=name, Scope=SCOPE, RegularExpressionList=[{"RegexString": "^/health$"}],
        Tags=[{"Key": k, "Value": v} for k, v in BORN_WITH.items()],
    )["Summary"]
    ctx.on_cleanup(lambda sid=created["Id"]: _drop_pattern_set(waf, name, sid))
    assert re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", created["Id"]), (
        f"CreateRegexPatternSet returned Id {created['Id']!r}"
    )
    arn = created["ARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/regexpatternset/"
        rf"{re.escape(name)}/{re.escape(created['Id'])}", arn), f"CreateRegexPatternSet ARN {arn!r}"

    before = _until_tags(waf, arn, BORN_WITH)

    waf.tag_resource(ResourceARN=arn, Tags=[{"Key": k, "Value": v} for k, v in ADDED.items()])
    _until_tags(waf, arn, {**BORN_WITH, **ADDED})

    waf.untag_resource(ResourceARN=arn, TagKeys=sorted(ADDED))
    after = _until_tags(waf, arn, BORN_WITH)
    assert after == before, f"tags after untag {after!r} differ from those listed before {before!r}"

    body = waf.get_regex_pattern_set(Name=name, Scope=SCOPE, Id=created["Id"])["RegexPatternSet"]
    patterns = [r["RegexString"] for r in body["RegularExpressionList"]]
    assert patterns == ["^/health$"], f"tagging changed the pattern list to {patterns!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
