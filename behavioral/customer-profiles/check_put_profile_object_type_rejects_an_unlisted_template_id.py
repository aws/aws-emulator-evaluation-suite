"""put-profile-object-type-rejects-an-unlisted-template-id."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-profile-object-type-rejects-an-unlisted-template-id"
GROUP = "object-type-templates"
SERVICES = ["customer-profiles"]


def _template_ids(cp) -> set:
    """The TemplateIds of every page of ListProfileObjectTypeTemplates."""
    ids, token = set(), None
    for _ in range(50):
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = cp.list_profile_object_type_templates(**kwargs)
        ids.update(t["TemplateId"] for t in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("ListProfileObjectTypeTemplates still returned a NextToken after 50 pages")


def _type_names(cp, domain: str) -> set:
    """ObjectTypeNames ListProfileObjectTypes returns for ``domain``, across all pages."""
    names, token = set(), None
    for _ in range(20):
        kwargs = {"DomainName": domain, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = cp.list_profile_object_types(**kwargs)
        names.update(i["ObjectTypeName"] for i in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError(f"ListProfileObjectTypes for {domain!r} kept paging past 20 pages")


def _until_listed(ctx, cp, domain: str, name: str) -> None:
    """Poll ListProfileObjectTypes until ``name`` appears; raise when time runs out."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        names = _type_names(cp, domain)
        if name in names:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{name!r} was never listed in {domain!r}: {sorted(names)!r}")
        time.sleep(2)


def _code_and_message(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutProfileObjectType to be refused, it returned {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutProfileObjectType refuses a TemplateId the template listing does not hold and stores no
    object type, while the same request naming a listed TemplateId creates it.
    """
    cp = ctx.client("customer-profiles")
    ids = _template_ids(cp)
    assert ids, "ListProfileObjectTypeTemplates returned no templates"
    listed = sorted(ids)[0]
    unlisted = ctx.unique_name("sim2real-tpl-")
    assert unlisted not in ids, f"{unlisted!r} is unexpectedly a listed template"

    domain = ctx.unique_name("sim2real-behav-cpbad-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    object_type = ctx.unique_name("sim2real_behav_ot_")
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=object_type),
        "ResourceNotFoundException",
    ))
    got = _code_and_message(lambda: cp.put_profile_object_type(
        DomainName=domain, ObjectTypeName=object_type, TemplateId=unlisted,
        Description="records mapped by a template", Tags={"sim2real": CHECK},
    ))
    code, message = got
    assert (
        code == "BadRequestException"
        and message.startswith("Template ")
        and message.endswith(" is not known")
        and unlisted in message
    ), (
        f"putting an unlisted TemplateId gave {got!r}"
    )

    # The put with a listed TemplateId below lists this same name, so this absence is not an
    # empty listing that could never show it.
    assert object_type not in _type_names(cp, domain), f"refused {object_type!r} is listed anyway"
    absent = _code_and_message(
        lambda: cp.get_profile_object_type(DomainName=domain, ObjectTypeName=object_type)
    )
    code, message = absent
    assert (
        code == "ResourceNotFoundException"
        and message.startswith("ObjectType ")
        and message.endswith(" not found")
        and object_type in message
    ), (
        f"reading the refused object type gave {absent!r}"
    )

    created = cp.put_profile_object_type(
        DomainName=domain, ObjectTypeName=object_type, TemplateId=listed,
        Description="records mapped by a template", Tags={"sim2real": CHECK},
    )
    assert created.get("TemplateId") == listed, (
        f"the listed TemplateId {listed!r} put back {created.get('TemplateId')!r}"
    )
    _until_listed(ctx, cp, domain, object_type)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
