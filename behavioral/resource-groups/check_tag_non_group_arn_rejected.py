"""tag-non-group-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'tag-non-group-arn-rejected'
GROUP = 'tagging'
SERVICES = ['resource-groups']

# The Arn constraint AWS quotes when a Tag target is not a resource group ARN.
_ARN_RULE = (
    "arn:aws(-[a-z]+)*:resource-groups(-(test|beta|gamma))?:[a-z]{2,4}(-[a-z]+)+-\\d{1}:"
    "[0-9]{12}:group/([a-zA-Z0-9_\\.-]{1,300}|[a-zA-Z0-9_\\.-]{1,150}/[a-z0-9]{26})"
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected Tag to be refused, but it returned {result!r}")


def _tagged_with(rg, key: str, value: str) -> set[str]:
    """ARNs of every resource SearchResources finds carrying ``key=value``."""
    query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps({
            "ResourceTypeFilters": ["AWS::AllSupported"],
            "TagFilters": [{"Key": key, "Values": [value]}],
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Tag accepts only a resource group ARN: an OpenSearch domain ARN is refused with
    BadRequestException and the tag reaches no resource, while the same tag lands on a group.

    Reference: https://docs.aws.amazon.com/ARG/latest/APIReference/API_Tag.html
    """
    rg = ctx.client("resource-groups")
    name = ctx.unique_name("sim2real-rg-tagarn-")
    marker = f"{name}-marker"
    query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps({
            "ResourceTypeFilters": ["AWS::AllSupported"],
            "TagFilters": [{"Key": f"{name}-members", "Values": ["none"]}],
        }),
    }
    created = rg.create_group(Name=name, ResourceQuery=query, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=name), "NotFoundException"))
    group_arn = created["Group"]["GroupArn"]
    partition = group_arn.split(":", 2)[1]
    expected_arn = f"arn:{partition}:resource-groups:{ctx.region}:{ctx.account}:group/{name}"
    assert re.fullmatch(r"aws(-[a-z]+)*", partition) and group_arn == expected_arn, (
        f"CreateGroup returned an ARN of unexpected form: {group_arn!r}"
    )

    domain_arn = f"arn:{partition}:es:{ctx.region}:{ctx.account}:domain/{name.lower()}"
    code, message = _refusal(lambda: rg.tag(Arn=domain_arn, Tags={marker: "refused"}))
    assert code == "BadRequestException", f"Tag on a domain ARN answered {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value at 'arn' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_ARN_RULE}"
    )
    assert message == expected, f"Tag on a domain ARN gave message {message!r}"

    tagged = rg.tag(Arn=group_arn, Tags={marker: "accepted"})
    assert tagged["Tags"] == {marker: "accepted"}, f"Tag on the group echoed {tagged['Tags']!r}"
    stored = rg.get_tags(Arn=group_arn)["Tags"]
    assert stored == {"sim2real": CHECK, marker: "accepted"}, f"GetTags on the group: {stored!r}"

    # The tag index is eventually consistent: wait for the accepted tag to be searchable.
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    start = time.monotonic()
    found: set[str] = set()
    while True:
        found = _tagged_with(rg, marker, "accepted")
        if found:
            break
        if time.monotonic() - start > budget:
            raise AssertionError(f"the tag on the group never became searchable in {budget}s")
        time.sleep(2)
    latency = time.monotonic() - start
    assert found == {group_arn}, f"resources tagged {marker}=accepted: {sorted(found)!r}"

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    refused_hits: set[str] = set()
    while True:
        refused_hits |= _tagged_with(rg, marker, "refused")
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert refused_hits == set(), (
        f"the refused tag is on {sorted(refused_hits)!r} after {window:.0f}s"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
