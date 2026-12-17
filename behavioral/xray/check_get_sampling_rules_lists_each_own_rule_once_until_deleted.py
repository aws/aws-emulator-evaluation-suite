"""get-sampling-rules-lists-each-own-rule-once-until-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-sampling-rules-lists-each-own-rule-once-until-deleted"
GROUP = "state"
SERVICES = ["xray"]

_MAX_PAGES = 50
_RULE_GONE = ("InvalidRequestException", "Sampling rule does not exist")


def _walk(xray):
    """The full GetSamplingRules list, following any NextToken until none is returned."""
    pages = []
    token = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = xray.get_sampling_rules(**kwargs)
        pages.append(page["SamplingRuleRecords"])
        token = page.get("NextToken")
        if not token:
            return pages
        assert len(pages) < _MAX_PAGES, f"GetSamplingRules still paging after {len(pages)} pages"


def _arns(pages):
    return [r["SamplingRule"]["RuleARN"] for page in pages for r in page]


def _until(fn, done, timeout_s=60.0):
    """Poll ``fn()`` until ``done(result)``, reading first and sleeping 2 s between reads."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def _delete_rule(xray, name):
    """Delete the rule; only X-Ray's own not-found answer counts as already gone."""
    try:
        xray.delete_sampling_rule(RuleName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err.get("Code"), err.get("Message")) != _RULE_GONE:
            raise


def _rule(name, priority, service):
    return {
        "RuleName": name, "ResourceARN": "*", "Priority": priority, "FixedRate": 0.25,
        "ReservoirSize": 2, "ServiceName": service, "ServiceType": "*", "Host": "*",
        "HTTPMethod": "GET", "URLPath": "/paged/*", "Version": 1,
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetSamplingRules lists each rule the caller created exactly once, with the fields it was
    created with, and no rule twice; once one rule is deleted the list drops it and keeps the rest.
    """
    xray = ctx.client("xray")
    prefix = ctx.unique_name("sim2real-srpg-")
    wanted = {}
    for i in range(3):
        name = f"{prefix}-{i}"
        body = _rule(name, 9001 + i, f"{prefix}-svc{i}")
        rec = xray.create_sampling_rule(
            SamplingRule=body, Tags=[{"Key": "sim2real", "Value": prefix}]
        )["SamplingRuleRecord"]["SamplingRule"]
        ctx.on_cleanup(lambda n=name: _delete_rule(xray, n))
        arn = rec["RuleARN"]
        expected_arn = f"arn:{arn.split(':')[1]}:xray:{ctx.region}:{ctx.account}:sampling-rule/{name}"
        assert arn == expected_arn, f"created rule ARN {arn!r}, expected {expected_arn!r}"
        wanted[arn] = body

    def own_listed(pages):
        return [a for a in _arns(pages) if a in wanted]

    pages = _until(lambda: _walk(xray), lambda p: set(own_listed(p)) == set(wanted))
    arns = _arns(pages)
    dupes = sorted({a for a in arns if arns.count(a) > 1})
    assert dupes == [], f"{len(dupes)} rule ARN(s) listed more than once: {dupes!r}"
    own = own_listed(pages)
    assert sorted(own) == sorted(wanted), f"own rules listed {own!r}, expected {sorted(wanted)!r}"

    for page in pages:
        for rec in page:
            rule = rec["SamplingRule"]
            if rule["RuleARN"] not in wanted:
                continue
            got = {k: rule.get(k) for k in wanted[rule["RuleARN"]]}
            assert got == wanted[rule["RuleARN"]], (
                f"listed rule {got!r}, expected {wanted[rule['RuleARN']]!r}"
            )

    gone_arn = sorted(wanted)[0]
    xray.delete_sampling_rule(RuleARN=gone_arn)
    remaining = set(wanted) - {gone_arn}
    after = _until(lambda: _walk(xray), lambda p: set(own_listed(p)) == remaining)
    left = own_listed(after)
    assert sorted(left) == sorted(remaining), (
        f"after one delete own rules listed {left!r}, expected {sorted(remaining)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
