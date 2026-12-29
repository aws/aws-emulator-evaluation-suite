"""regex-pattern-longer-than-200-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "regex-pattern-longer-than-200-characters-rejected"
GROUP = "validation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The regional per-pattern character limit; not adjustable.
LIMIT = 200


def _pattern(length: int) -> str:
    """A valid anchored regex of exactly ``length`` characters."""
    core = "^ab" + "c" * (length - 4) + "$"
    assert len(core) == length, f"built a {len(core)}-character pattern for {length}"
    return core


def _refusal(call) -> dict:
    """Code and message of the refusal; a success fails the check, naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return {"code": exc.response["Error"]["Code"],
                "message": exc.response["Error"].get("Message", "")}
    raise AssertionError(f"the over-long pattern was accepted: {sorted(answer)!r}")


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
                raise

    return run_undo


def _listed(waf) -> dict:
    """Every REGIONAL regex pattern set summary by name, across every page."""
    found, marker = {}, None
    while True:
        page = waf.list_regex_pattern_sets(Scope=SCOPE, Limit=100,
                                           **({"NextMarker": marker} if marker else {}))
        found.update({s["Name"]: s for s in page.get("RegexPatternSets", [])})
        marker = page.get("NextMarker")
        if not marker or not page.get("RegexPatternSets"):
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A regex pattern of 201 characters is refused on CreateRegexPatternSet and on an update,
    storing nothing, while a 200-character pattern is accepted and survives the refused update.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/limits.html
    """
    waf = ctx.client("wafv2")
    at_limit, over = _pattern(LIMIT), _pattern(LIMIT + 1)

    refused_name = ctx.unique_name("sim2real-rxlen-over-")

    def _drop(name: str) -> None:
        summary = _listed(waf).get(name)
        if summary:
            waf.delete_regex_pattern_set(Name=name, Scope=SCOPE, Id=summary["Id"],
                                         LockToken=summary["LockToken"])

    # Registered before the call so an unexpected acceptance does not leave a set behind.
    ctx.on_cleanup(_gone_ok(lambda: _drop(refused_name)))
    got = _refusal(lambda: waf.create_regex_pattern_set(
        Name=refused_name, Scope=SCOPE, RegularExpressionList=[{"RegexString": over}],
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    # The apostrophe is U+2019.
    expected = {"code": "WAFLimitsExceededException",
                "message": "AWS WAF couldn’t perform the operation because you exceeded your "
                           "resource limit NUM_CHARS_IN_REGEX_PATTERN"}
    assert got == expected, f"a {LIMIT + 1}-character pattern on create: {got!r}"

    kept_name = ctx.unique_name("sim2real-rxlen-at-")
    created = waf.create_regex_pattern_set(
        Name=kept_name, Scope=SCOPE, RegularExpressionList=[{"RegexString": at_limit}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    set_id = created["Id"]

    def _drop_kept() -> None:
        lock = waf.get_regex_pattern_set(Name=kept_name, Scope=SCOPE, Id=set_id)["LockToken"]
        waf.delete_regex_pattern_set(Name=kept_name, Scope=SCOPE, Id=set_id, LockToken=lock)

    ctx.on_cleanup(_gone_ok(_drop_kept))

    assert UUID.fullmatch(set_id), f"CreateRegexPatternSet returned an Id of length {len(set_id)}"
    set_prefix = f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/regexpatternset/{kept_name}/"
    assert created["ARN"] == set_prefix + set_id, (
        f"CreateRegexPatternSet returned an ARN not of the form {set_prefix}<id>: "
        f"{created['ARN'][:60]!r}..."
    )
    assert UUID.fullmatch(created["LockToken"]), "CreateRegexPatternSet returned a non-UUID LockToken"

    # A list read straight after a create may lag; poll until the control appears (bounded).
    for _ in range(10):
        names = set(_listed(waf))
        if kept_name in names:
            break
        time.sleep(2.0)
    assert kept_name in names and refused_name not in names, (
        f"listing: control present={kept_name in names!r}, refused present={refused_name in names!r}"
    )

    read = waf.get_regex_pattern_set(Name=kept_name, Scope=SCOPE, Id=set_id)
    lock = read["LockToken"]
    got = _refusal(lambda: waf.update_regex_pattern_set(
        Name=kept_name, Scope=SCOPE, Id=set_id, LockToken=lock,
        RegularExpressionList=[{"RegexString": over}]))
    assert got == expected, f"a {LIMIT + 1}-character pattern on update: {got!r}"

    after = waf.get_regex_pattern_set(Name=kept_name, Scope=SCOPE, Id=set_id)
    stored = [r["RegexString"] for r in after["RegexPatternSet"]["RegularExpressionList"]]
    assert stored == [at_limit], f"the refused update changed the set: lengths {[len(s) for s in stored]!r}"
    assert after["LockToken"] == lock, "the refused update rotated the lock token"

    # The identical update at the limit, with the same token, is accepted.
    waf.update_regex_pattern_set(
        Name=kept_name, Scope=SCOPE, Id=set_id, LockToken=lock,
        RegularExpressionList=[{"RegexString": at_limit}, {"RegexString": "^z$"}])
    final = waf.get_regex_pattern_set(Name=kept_name, Scope=SCOPE, Id=set_id)["RegexPatternSet"]
    final_set = sorted(r["RegexString"] for r in final["RegularExpressionList"])
    assert final_set == sorted([at_limit, "^z$"]), f"the accepted update stored {final_set!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
