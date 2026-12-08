"""object-type-built-from-a-listed-template-inherits-its-settings-and-stores-no-fields."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-type-built-from-a-listed-template-inherits-its-settings-and-stores-no-fields"
GROUP = "object-type-templates"
SERVICES = ["customer-profiles"]


def _all_templates(cp) -> list:
    """Every ListProfileObjectTypeTemplates item, following NextToken to the last page."""
    items, token = [], None
    for _ in range(50):
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = cp.list_profile_object_type_templates(**kwargs)
        items.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return items
    raise AssertionError("ListProfileObjectTypeTemplates still returned a NextToken after 50 pages")


def _domain_object_types(cp, domain: str) -> dict:
    """ObjectTypeName -> list item, over every page of ListProfileObjectTypes for one domain."""
    found, token = {}, None
    for _ in range(20):
        kwargs = {"DomainName": domain, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = cp.list_profile_object_types(**kwargs)
        for item in page.get("Items", []):
            found[item["ObjectTypeName"]] = item
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"ListProfileObjectTypes for {domain!r} kept paging past 20 pages")


def _listing_until(ctx, cp, domain: str, name: str, present: bool) -> dict:
    """Poll the domain's object types until ``name`` is listed (or unlisted); raise when time runs out."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        found = _domain_object_types(cp, domain)
        if (name in found) == present:
            return found
        if time.monotonic() > deadline:
            state = "listed" if present else "unlisted"
            raise AssertionError(f"{name!r} never became {state} in {domain!r}: {sorted(found)!r}")
        time.sleep(2)


def _template_with_settings(cp, template_ids: list) -> tuple:
    """The first template read whose AllowProfileCreation is true or that sets a timestamp format,
    so an object type that ignored the template would read back differently."""
    for template_id in template_ids:
        tpl = cp.get_profile_object_type_template(TemplateId=template_id)
        if tpl.get("AllowProfileCreation") is True or tpl.get("SourceLastUpdatedTimestampFormat"):
            return template_id, tpl
    raise AssertionError(
        f"no sourced template allows profile creation or sets a timestamp format: {template_ids!r}"
    )


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A listed template reads back with its listed source; an object type put with only its TemplateId
    takes the template's profile-creation and timestamp settings, returns no Fields or Keys of its own,
    lists in its domain, and reads as not found once deleted.
    """
    cp = ctx.client("customer-profiles")

    listed = {t["TemplateId"]: t for t in _all_templates(cp)}
    sourced = sorted(tid for tid, t in listed.items() if t.get("SourceName") and t.get("SourceObject"))
    assert sourced, f"no listed template names a SourceName and SourceObject: {sorted(listed)!r}"
    template_id, tpl = _template_with_settings(cp, sourced)
    row = listed[template_id]

    got_ids = (tpl.get("TemplateId"), tpl.get("SourceName"), tpl.get("SourceObject"))
    want_ids = (template_id, row["SourceName"], row["SourceObject"])
    assert got_ids == want_ids, f"template read back as {got_ids!r}, the listing said {want_ids!r}"
    assert tpl.get("Fields") and tpl.get("Keys"), (
        f"template {template_id!r} defines fields {sorted(tpl.get('Fields') or {})!r} "
        f"and keys {sorted(tpl.get('Keys') or {})!r}"
    )

    domain = ctx.unique_name("sim2real-behav-cptpl-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    object_type = ctx.unique_name("sim2real_behav_ot_")
    cp.put_profile_object_type(
        DomainName=domain, ObjectTypeName=object_type, TemplateId=template_id,
        Description="records mapped by a predefined template", Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=object_type),
        "ResourceNotFoundException",
    ))

    stored = cp.get_profile_object_type(DomainName=domain, ObjectTypeName=object_type)
    assert stored.get("TemplateId") == template_id, (
        f"GetProfileObjectType TemplateId is {stored.get('TemplateId')!r}, expected {template_id!r}"
    )
    inherited = (stored.get("AllowProfileCreation"), stored.get("SourceLastUpdatedTimestampFormat"))
    expected = (tpl.get("AllowProfileCreation"), tpl.get("SourceLastUpdatedTimestampFormat"))
    assert inherited == expected, (
        f"object type AllowProfileCreation/SourceLastUpdatedTimestampFormat are {inherited!r}, "
        f"the template's are {expected!r}"
    )
    own = sorted(k for k in ("Fields", "Keys") if stored.get(k))
    assert own == [], f"an object type built from a template returned its own {own!r}"

    in_domain = _listing_until(ctx, cp, domain, object_type, present=True)
    assert in_domain[object_type]["Description"] == "records mapped by a predefined template", (
        f"listed description is {in_domain[object_type]['Description']!r}"
    )

    cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=object_type)
    _listing_until(ctx, cp, domain, object_type, present=False)
    got = _error(lambda: cp.get_profile_object_type(DomainName=domain, ObjectTypeName=object_type))
    code, message = got
    assert (
        code == "ResourceNotFoundException"
        and message.startswith("ObjectType ")
        and message.endswith(" not found")
        and object_type in message
    ), (
        f"reading the deleted object type gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
