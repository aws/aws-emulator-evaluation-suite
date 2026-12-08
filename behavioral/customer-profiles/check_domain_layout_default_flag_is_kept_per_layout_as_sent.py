"""domain-layout-default-flag-is-kept-per-layout-as-sent."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-layout-default-flag-is-kept-per-layout-as-sent"
GROUP = "layouts"
SERVICES = ["customer-profiles"]

_BODY = '{"widgets":[{"id":"summary","type":"profile-summary"}]}'


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _flags(cp, domain: str) -> dict:
    """``{LayoutDefinitionName: IsDefault}`` over every page of the domain's layouts."""
    found: dict = {}
    kwargs: dict = {"DomainName": domain, "MaxResults": 100}
    while True:
        page = cp.list_domain_layouts(**kwargs)
        for item in page.get("Items", []):
            found[item["LayoutDefinitionName"]] = item["IsDefault"]
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


def _until(read, want, budget_s: float):
    """Call ``read()`` until it returns ``want`` or the budget runs out; the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The layout API stores IsDefault on each layout as sent: two layouts created as default both
    read true, and clearing the flag on one by UpdateDomainLayout leaves the other default.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpl-")
    first = ctx.unique_name("sim2real-behav-lay-a-")
    second = ctx.unique_name("sim2real-behav-lay-b-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    for name, display in ((first, "Primary view"), (second, "Secondary view")):
        made = cp.create_domain_layout(
            DomainName=domain, LayoutDefinitionName=name, Description=f"{display} for agents",
            DisplayName=display, IsDefault=True, LayoutType="PROFILE_EXPLORER", Layout=_BODY,
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: cp.delete_domain_layout(DomainName=domain, LayoutDefinitionName=n),
            "ResourceNotFoundException", "BadRequestException",
        ))
        assert made["IsDefault"] is True, (
            f"layout created with IsDefault true came back with {made['IsDefault']!r}"
        )

    both = {first: True, second: True}
    seen = _until(lambda: _flags(cp, domain), both, max(10.0, min(30.0, ctx.time_left() - 90.0)))
    assert seen == both, f"after two default creates the listing reports {seen!r}, expected {both!r}"
    read_first = cp.get_domain_layout(DomainName=domain, LayoutDefinitionName=first)
    assert read_first["IsDefault"] is True, (
        f"creating a second default layout changed the first to IsDefault={read_first['IsDefault']!r}"
    )

    updated = cp.update_domain_layout(DomainName=domain, LayoutDefinitionName=second, IsDefault=False)
    assert updated["IsDefault"] is False, (
        f"UpdateDomainLayout with IsDefault false answered {updated['IsDefault']!r}"
    )

    budget = max(10.0, min(30.0, ctx.time_left() - 60.0))
    read_second = _until(
        lambda: cp.get_domain_layout(DomainName=domain, LayoutDefinitionName=second)["IsDefault"],
        False, budget,
    )
    assert read_second is False, f"the cleared layout still reads IsDefault={read_second!r}"
    after_first = cp.get_domain_layout(DomainName=domain, LayoutDefinitionName=first)
    assert after_first["IsDefault"] is True, (
        f"clearing the other layout's flag changed this one to IsDefault={after_first['IsDefault']!r}"
    )
    assert after_first["Layout"] == _BODY, f"the untouched layout's body became {after_first['Layout']!r}"

    want = {first: True, second: False}
    seen = _until(lambda: _flags(cp, domain), want, max(10.0, min(30.0, ctx.time_left() - 60.0)))
    assert seen == want, f"after the update the listing reports {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
