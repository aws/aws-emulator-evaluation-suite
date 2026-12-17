"""search-resources-tag-filters-all-keys-any-value."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'search-resources-tag-filters-all-keys-any-value'
GROUP = 'search'
SERVICES = ['resource-groups']


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _search(rg, filters: list[dict]) -> set[str]:
    """ARNs of the resource groups a TAG_FILTERS_1_0 search with ``filters`` returns, all pages."""
    query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps({
            "ResourceTypeFilters": ["AWS::ResourceGroups::Group"],
            "TagFilters": filters,
        }),
    }
    arns: set[str] = set()
    token = None
    while True:
        kwargs = {"ResourceQuery": query}
        if token:
            kwargs["NextToken"] = token
        page = rg.search_resources(**kwargs)
        errors = page.get("QueryErrors") or []
        assert errors == [], f"SearchResources reported query errors: {errors!r}"
        arns.update(r["ResourceArn"] for r in page["ResourceIdentifiers"])
        token = page.get("NextToken")
        if not token:
            return arns


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A tag search returns only resources that carry every filtered key with one of its listed
    values; a key filter without values matches the key at any value.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/gettingstarted-query.html
    """
    rg = ctx.client("resource-groups")
    base = ctx.unique_name("sim2real-rg-tagsearch-")
    tier, zone = f"{base}-tier", f"{base}-zone"
    members = {
        "a": {tier: "gold", zone: "east"},
        "b": {tier: "silver", zone: "east"},
        "c": {tier: "gold", zone: "west"},
        "d": {tier: "gold"},
    }
    own_query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps({
            "ResourceTypeFilters": ["AWS::AllSupported"],
            "TagFilters": [{"Key": f"{base}-members", "Values": ["none"]}],
        }),
    }
    arn = {}
    for label, member_tags in members.items():
        group_name = f"{base}-{label}"
        made = rg.create_group(
            Name=group_name, ResourceQuery=own_query, Tags={"sim2real": CHECK, **member_tags}
        )
        ctx.on_cleanup(
            _teardown(lambda n=group_name: rg.delete_group(Group=n), "NotFoundException")
        )
        arn[label] = made["Group"]["GroupArn"]
        shape = (
            rf"arn:aws[a-z-]*:resource-groups:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":group/{re.escape(group_name)}"
        )
        assert re.fullmatch(shape, arn[label]), (
            f"CreateGroup for member {label!r} returned an ARN of unexpected form: {arn[label]!r}"
        )

    cases = [
        ("both keys, one value each", [{"Key": tier, "Values": ["gold"]},
                                       {"Key": zone, "Values": ["east"]}], {"a"}),
        ("both keys, two tier values", [{"Key": tier, "Values": ["gold", "silver"]},
                                        {"Key": zone, "Values": ["east"]}], {"a", "b"}),
        ("one key, one value", [{"Key": tier, "Values": ["gold"]}], {"a", "c", "d"}),
        ("zone key with no values", [{"Key": zone}], {"a", "b", "c"}),
        ("tier gold, either zone", [{"Key": tier, "Values": ["gold"]},
                                    {"Key": zone, "Values": ["east", "west"]}], {"a", "c"}),
        ("value no member carries", [{"Key": tier, "Values": ["bronze"]}], set()),
    ]

    # The tag index converges after the writes; wait until a search on each key sees its members.
    def _budget() -> float:
        left = ctx.time_left()
        return 90.0 if left is None else max(5.0, min(90.0, left - 60.0))

    every = set(arn.values())
    for key, holders in ((tier, set(members)), (zone, {"a", "b", "c"})):
        want_arns = {arn[k] for k in holders}
        budget = _budget()
        deadline = time.monotonic() + budget
        while True:
            seen = _search(rg, [{"Key": key}])
            if seen == want_arns:
                break
            if time.monotonic() > deadline:
                missing = sorted(k for k in holders if arn[k] not in seen)
                raise AssertionError(
                    f"members {missing!r} never became searchable by key {key!r} in {budget:.0f}s"
                )
            time.sleep(2)

    for label, filters, want in cases:
        expected = {arn[k] for k in want}
        deadline = time.monotonic() + _budget()
        got = _search(rg, filters)
        while got != expected and time.monotonic() < deadline:
            time.sleep(2)
            got = _search(rg, filters)
        named = sorted(k for k, v in arn.items() if v in got)
        foreign = len(got - every)
        assert got == expected, (
            f"{label}: search returned members {named!r} plus {foreign} other resource(s), "
            f"expected {sorted(want)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
