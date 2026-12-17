"""list-omni-slos-filters-and-sorts-by-name-within-a-space."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-omni-slos-filters-and-sorts-by-name-within-a-space"
GROUP = "slos"
SERVICES = ["cloudwatchomni"]

_PERIODS = {
    "periods": {
        "periodMinutes": 5,
        "query": {"language": "PROMQL",
                  "expression": "histogram_quantile(0.99, sum by (le) (rate(latency_bucket[$__interval])))"},
        "good": {"comparator": "LT", "threshold": 0.25},
    }
}
_WINDOW = {"target": 99.0, "timeWindow": {"calendar": {"unit": "WEEK", "weekStartDay": "SUNDAY"}}}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_space(ctx, cwo) -> str:
    """Create a role, the account's domain and the Region's space for this check; return its id."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-slolist-role-")
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "cloudwatch.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(policy),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    domain_id = cwo.create_domain(name=ctx.unique_name("sim2real-slolist-dom-"),
                                  identityProviders=["IAM"])["domain"]["domainId"]
    ctx.on_cleanup(_teardown(lambda: cwo.delete_domain(domainId=domain_id),
                             "ResourceNotFoundException"))
    space_id = cwo.create_space(name=ctx.unique_name("sim2real-slolist-space-"),
                                domainId=domain_id, dataAccessRoleArn=arn)["space"]["spaceId"]
    ctx.on_cleanup(_teardown(lambda: cwo.delete_space(spaceId=space_id),
                             "ResourceNotFoundException", "AccessDeniedException"))
    return space_id


def _pages(cwo, **kw) -> list:
    """Every page ListOmniSlos returns for ``kw``, following nextToken."""
    pages = []
    while True:
        page = cwo.list_omni_slos(**kw)
        pages.append(page["items"])
        if not page.get("nextToken"):
            return pages
        kw["nextToken"] = page["nextToken"]


def _settled(ctx, read, want_ids: set):
    """Poll ``read()`` until its items carry exactly ``want_ids``; return those items."""
    left = ctx.time_left()
    deadline = time.monotonic() + (max(10.0, min(left - 30, 60)) if left is not None else 60)
    while True:
        items = read()
        if {i["sloId"] for i in items} == want_ids and len(items) == len(want_ids):
            return items
        if time.monotonic() > deadline:
            raise AssertionError(f"expected sloIds {sorted(want_ids)!r}, listed "
                                 f"{[i['sloId'] for i in items]!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control",
      "resource:account-singleton:cloudwatch-domain")
def run(ctx) -> None:
    """ListOmniSlos narrows a space's SLOs by namePrefix (leaving out one named otherwise), exact
    names and ids, sorts by name both ways and pages one item at a time; a repeated name makes a
    second SLO, and summaries omit the SLI.
    """
    cwo = ctx.client("cloudwatchomni")
    space = _own_space(ctx, cwo)
    prefix = ctx.unique_name("sim2real-slolist-")
    by_name = {}
    for suffix in ("-beta", "-alpha", "-alpha"):
        made = cwo.create_omni_slo(spaceId=space, name=prefix + suffix, sli=_PERIODS,
                                   objective=_WINDOW, serviceAttributes={"serviceName": "search"},
                                   tags={"sim2real": CHECK})["slo"]
        ctx.on_cleanup(_teardown(lambda sid=made["sloId"]: cwo.delete_omni_slo(spaceId=space,
                                                                                sloId=sid)))
        by_name.setdefault(made["name"], []).append(made["sloId"])
    alpha, beta = by_name[prefix + "-alpha"], by_name[prefix + "-beta"]
    assert len(set(alpha)) == 2, f"two SLOs named alike must get two sloIds, got {alpha!r}"
    every = set(alpha) | set(beta)
    # An SLO in the same space whose name lies outside the prefix: listed unfiltered, never under it.
    outsider = cwo.create_omni_slo(spaceId=space, name=ctx.unique_name("sim2real-slolist-other-"),
                                   sli=_PERIODS, objective=_WINDOW,
                                   serviceAttributes={"serviceName": "search"},
                                   tags={"sim2real": CHECK})["slo"]["sloId"]
    ctx.on_cleanup(_teardown(lambda: cwo.delete_omni_slo(spaceId=space, sloId=outsider)))
    _settled(ctx, lambda: [i for p in _pages(cwo, spaceId=space) for i in p], every | {outsider})

    asc = _settled(ctx, lambda: [i for p in _pages(
        cwo, spaceId=space, filterCriteria={"namePrefix": prefix}, sortBy="NAME", sortOrder="ASC")
        for i in p], every)
    names = [i["name"] for i in asc]
    assert names == [prefix + "-alpha", prefix + "-alpha", prefix + "-beta"], (
        f"NAME ASC listed {names!r}"
    )
    desc = _settled(ctx, lambda: [i for p in _pages(
        cwo, spaceId=space, filterCriteria={"namePrefix": prefix}, sortBy="NAME", sortOrder="DESC")
        for i in p], every)
    names = [i["name"] for i in desc]
    assert names == [prefix + "-beta", prefix + "-alpha", prefix + "-alpha"], (
        f"NAME DESC listed {names!r}"
    )
    # A calendar window with no timeZone is stored with the documented default, UTC.
    stored = {"target": 99.0, "timeWindow": {"calendar": {
        "unit": "WEEK", "weekStartDay": "SUNDAY", "timeZone": "UTC"}}}
    for item in asc:
        assert "sli" not in item, f"a summary carries the SLI: {sorted(item)!r}"
        assert item["objective"] == stored, f"summary objective {item['objective']!r}"
        assert item["spaceId"] == space, f"summary names space {item['spaceId']!r}"

    named = _settled(ctx, lambda: [i for p in _pages(
        cwo, spaceId=space, filterCriteria={"names": [prefix + "-beta"]}) for i in p], set(beta))
    assert [i["name"] for i in named] == [prefix + "-beta"], f"names filter listed {named!r}"
    one = _settled(ctx, lambda: [i for p in _pages(
        cwo, spaceId=space, filterCriteria={"ids": [alpha[1]]}) for i in p], {alpha[1]})
    assert one[0]["name"] == prefix + "-alpha", f"ids filter listed {one!r}"

    pages = _pages(cwo, spaceId=space, filterCriteria={"namePrefix": prefix}, maxResults=1)
    sizes = [len(p) for p in pages]
    assert all(n <= 1 for n in sizes), f"maxResults=1 paged {sizes!r} items"
    paged = [i["sloId"] for p in pages for i in p]
    assert outsider not in paged, "namePrefix paging listed the SLO named outside the prefix"
    assert sorted(paged) == sorted(every), f"pages hold {paged!r}, expected each SLO once"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
