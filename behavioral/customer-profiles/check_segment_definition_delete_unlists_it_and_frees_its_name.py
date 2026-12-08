"""segment-definition-delete-unlists-it-and-frees-its-name."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "segment-definition-delete-unlists-it-and-frees-its-name"
GROUP = "lifecycle"
SERVICES = ["customer-profiles"]

_TAG = {"sim2real": "segment-definition-delete-unlists-it-and-frees-its-name"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _groups(last_name: str) -> dict:
    return {
        "Include": "ALL",
        "Groups": [
            {
                "Type": "ALL",
                "Dimensions": [
                    {"ProfileAttributes": {"LastName": {"DimensionType": "INCLUSIVE", "Values": [last_name]}}}
                ],
            }
        ],
    }


def _listed(cp, domain: str) -> set[str]:
    """Every segment definition name in ``domain``, following NextToken to the end."""
    names: set[str] = set()
    token = None
    while True:
        kwargs = {"DomainName": domain, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = cp.list_segment_definitions(**kwargs)
        names.update(i["SegmentDefinitionName"] for i in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return names


def _until(read, done, what: str, ctx):
    deadline = time.monotonic() + max(20.0, ctx.time_left() - 60)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _get_refusal(cp, domain: str, name: str) -> tuple[str, str]:
    try:
        got = cp.get_segment_definition(DomainName=domain, SegmentDefinitionName=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"GetSegmentDefinition still answered after delete: {got.get('DisplayName')!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteSegmentDefinition removes only its own definition from the domain's listing, makes
    GetSegmentDefinition answer not-found, and lets the same name hold a new definition.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpsd-")
    name = ctx.unique_name("sim2real-behav-sd-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=14, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    created = cp.create_segment_definition(
        DomainName=domain,
        SegmentDefinitionName=name,
        DisplayName="Doe households",
        SegmentGroups=_groups("Doe"),
        Tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cp.delete_segment_definition(DomainName=domain, SegmentDefinitionName=name),
            "ResourceNotFoundException",
        )
    )
    expected_arn = f"arn:aws:profile:{ctx.region}:{ctx.account}:domains/{domain}/segment-definitions/{name}"
    assert created["SegmentDefinitionArn"] == expected_arn, (
        f"SegmentDefinitionArn has an unexpected shape: {created['SegmentDefinitionArn']!r}"
    )

    before = _until(lambda: _listed(cp, domain), lambda n: name in n, f"{name} listed", ctx)
    others = before - {name}

    cp.delete_segment_definition(DomainName=domain, SegmentDefinitionName=name)

    code, message = _get_refusal(cp, domain, name)
    assert (code, message) == ("ResourceNotFoundException", f"Segment definition {name} is not found"), (
        f"GetSegmentDefinition after delete answered {(code, message)!r}"
    )
    after = _until(lambda: _listed(cp, domain), lambda n: name not in n, f"{name} unlisted", ctx)
    assert after == others, (
        f"the delete changed other definitions: lost {sorted(others - after)!r}, gained {sorted(after - others)!r}"
    )

    reused = cp.create_segment_definition(
        DomainName=domain,
        SegmentDefinitionName=name,
        DisplayName="Santos households",
        SegmentGroups=_groups("Santos"),
        Tags=_TAG,
    )
    assert reused["SegmentDefinitionArn"] == expected_arn, (
        f"the reused name minted ARN {reused['SegmentDefinitionArn']!r}, expected {expected_arn!r}"
    )
    fresh = cp.get_segment_definition(DomainName=domain, SegmentDefinitionName=name)
    assert fresh["DisplayName"] == "Santos households", (
        f"the reused name reads DisplayName {fresh['DisplayName']!r}, not the new definition's"
    )
    dims = fresh["SegmentGroups"]["Groups"][0]["Dimensions"][0]["ProfileAttributes"]["LastName"]
    assert dims == {"DimensionType": "INCLUSIVE", "Values": ["Santos"]}, (
        f"the reused name kept the old dimension: {dims!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
