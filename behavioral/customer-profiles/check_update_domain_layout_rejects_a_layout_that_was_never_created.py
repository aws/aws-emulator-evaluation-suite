"""update-domain-layout-rejects-a-layout-that-was-never-created."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-domain-layout-rejects-a-layout-that-was-never-created"
GROUP = "layouts"
SERVICES = ["customer-profiles"]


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _names(cp, domain: str) -> set:
    names: set = set()
    kwargs: dict = {"DomainName": domain, "MaxResults": 100}
    while True:
        page = cp.list_domain_layouts(**kwargs)
        names.update(i["LayoutDefinitionName"] for i in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return names
        kwargs["NextToken"] = token


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDomainLayout on a name the domain never held is refused and creates no layout,
    while the same update on the domain's own layout succeeds, keeping its create Version.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpl-")
    real = ctx.unique_name("sim2real-behav-lay-")
    ghost = ctx.unique_name("sim2real-behav-lay-none-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    made = cp.create_domain_layout(
        DomainName=domain, LayoutDefinitionName=real, Description="Orders panel for agents",
        DisplayName="Orders view", IsDefault=False, LayoutType="PROFILE_EXPLORER",
        Layout='{"widgets":[{"id":"orders","type":"object-table"}]}', Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_domain_layout(DomainName=domain, LayoutDefinitionName=real),
        "ResourceNotFoundException", "BadRequestException",
    ))
    assert made["Version"] == "0", f"a new layout reported Version {made['Version']!r}"

    code, message = _refusal(lambda: cp.update_domain_layout(
        DomainName=domain, LayoutDefinitionName=ghost, DisplayName="Renamed view",
    ))
    assert code == "BadRequestException", f"updating a layout never created gave {code!r}: {message!r}"
    assert message.startswith("Layout with name ") and message.endswith(" doesn't exist"), (
        f"refusal message does not read 'Layout with name <name> doesn't exist': {message!r}"
    )

    updated = cp.update_domain_layout(
        DomainName=domain, LayoutDefinitionName=real, DisplayName="Renamed view",
    )
    assert updated["DisplayName"] == "Renamed view", f"the update answered {updated['DisplayName']!r}"
    assert updated["Version"] == "0", f"the update answered Version {updated['Version']!r}"

    budget = max(10.0, min(30.0, ctx.time_left() - 60.0))
    deadline = time.monotonic() + budget
    while True:
        read = cp.get_domain_layout(DomainName=domain, LayoutDefinitionName=real)
        if read["DisplayName"] == "Renamed view" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert read["DisplayName"] == "Renamed view", f"the stored display name is {read['DisplayName']!r}"
    assert read["Version"] == "0", f"GetDomainLayout reports Version {read['Version']!r} after an update"
    assert read["CreatedAt"] == made["CreatedAt"], (
        f"the update moved CreatedAt from {made['CreatedAt']!r} to {read['CreatedAt']!r}"
    )

    names = _names(cp, domain)
    assert names == {real}, f"the domain lists layouts {sorted(names)!r}, expected only its own one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
