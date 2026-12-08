"""get-profile-object-type-template-rejects-an-unlisted-template-id."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-profile-object-type-template-rejects-an-unlisted-template-id"
GROUP = "object-type-templates"
SERVICES = ["customer-profiles"]


def _listed_template_ids(cp) -> set:
    """Every TemplateId ListProfileObjectTypeTemplates returns, across all pages."""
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the read to be refused, it returned {result!r}")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetProfileObjectTypeTemplate answers a listed TemplateId and refuses, as not found, an id
    of the same form that the template listing does not hold.
    """
    cp = ctx.client("customer-profiles")
    ids = _listed_template_ids(cp)
    assert ids, "ListProfileObjectTypeTemplates returned no templates"
    known = sorted(ids)[0]

    control = cp.get_profile_object_type_template(TemplateId=known)
    assert control.get("TemplateId") == known, (
        f"reading listed template {known!r} returned TemplateId {control.get('TemplateId')!r}"
    )

    unlisted = ctx.unique_name("sim2real-tpl-")
    assert unlisted not in ids, f"{unlisted!r} is unexpectedly a listed template"
    got = _refusal(lambda: cp.get_profile_object_type_template(TemplateId=unlisted))
    code, message = got
    assert (
        code == "ResourceNotFoundException"
        and message.startswith("ProfileObjectTypeTemplate ")
        and message.endswith(" not found.")
        and unlisted in message
    ), (
        f"reading unlisted template gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
