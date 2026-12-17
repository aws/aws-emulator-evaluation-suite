"""regex-pattern-set-get-returns-each-member-create-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "regex-pattern-set-get-returns-each-member-create-set"
GROUP = "regex-pattern-set"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_PATTERNS = ["^/admin(/.*)?$", "I[a@]mAB[a@]dRequest", "\\.(php|asp)x?$"]
_DESCRIPTION = "Paths and tokens to inspect, case kept as written."


def _gone(fn):
    """Run a delete; only WAFNonexistentItemException means it is already gone."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
                raise

    return run_undo


def _delete_set(waf, name: str, set_id: str) -> None:
    token = waf.get_regex_pattern_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
    waf.delete_regex_pattern_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=token)


def _listed(waf, set_id: str):
    """The ListRegexPatternSets summary for set_id, following NextMarker to the end."""
    kwargs = {"Scope": _SCOPE, "Limit": 100}
    while True:
        page = waf.list_regex_pattern_sets(**kwargs)
        for summary in page.get("RegexPatternSets", []):
            if summary["Id"] == set_id:
                return summary
        marker = page.get("NextMarker")
        if not marker or not page.get("RegexPatternSets"):
            return None
        kwargs["NextMarker"] = marker


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetRegexPatternSet returns the Name, Description and every RegexString CreateRegexPatternSet
    was given, byte for byte, and ListRegexPatternSets lists the same Name and Description.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-regex-pattern-set-managing.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-regex-")

    summary = waf.create_regex_pattern_set(
        Name=name,
        Scope=_SCOPE,
        Description=_DESCRIPTION,
        RegularExpressionList=[{"RegexString": p} for p in _PATTERNS],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(_gone(lambda: _delete_set(waf, name, summary["Id"])))

    got = waf.get_regex_pattern_set(Name=name, Scope=_SCOPE, Id=summary["Id"])
    rps = got["RegexPatternSet"]
    assert rps["Name"] == name, f"Name read back as {rps['Name']!r}"
    assert (rps["Id"], rps["ARN"]) == (summary["Id"], summary["ARN"]), (
        "GetRegexPatternSet returned a different Id or ARN than CreateRegexPatternSet"
    )
    assert rps.get("Description") == _DESCRIPTION, f"Description read back as {rps.get('Description')!r}"
    strings = sorted(r["RegexString"] for r in rps["RegularExpressionList"])
    assert strings == sorted(_PATTERNS), f"RegexString values read back as {strings!r}"
    assert got["LockToken"] == summary["LockToken"], (
        "an untouched set's LockToken changed between CreateRegexPatternSet and GetRegexPatternSet"
    )

    listed = _listed(waf, summary["Id"])
    assert listed is not None, "the new regex pattern set is missing from ListRegexPatternSets"
    assert (listed["Name"], listed.get("Description")) == (name, _DESCRIPTION), (
        f"ListRegexPatternSets summary has Name/Description {(listed['Name'], listed.get('Description'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
