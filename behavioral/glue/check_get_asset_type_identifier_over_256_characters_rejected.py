"""get-asset-type-identifier-over-256-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-type-identifier-over-256-characters-rejected"
GROUP = "validation"
SERVICES = ["glue"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetAssetType refuses a 257-character identifier as invalid input, and an id of the check's
    own form type, readable through GetFormType, names no asset type and answers not-found.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_GetAssetType.html
    """
    glue = ctx.client("glue")
    name = "At" + "".join(ch for ch in ctx.unique_name("sim2real-getat-") if ch.isalnum())
    schema = f"structure {name} {{\n    region: String\n}}"

    form_type_id = glue.put_form_type(Name=name, Schema=schema)["Id"]

    def drop_form_type(fid=form_type_id) -> None:
        try:
            glue.delete_form_type(Identifier=fid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    ctx.on_cleanup(drop_form_type)

    as_form = glue.get_form_type(Identifier=form_type_id)
    assert as_form["Name"] == name, f"GetFormType read the form type as {as_form.get('Name')!r}"

    code, message = _refusal(lambda: glue.get_asset_type(Identifier=form_type_id))
    assert code == "EntityNotFoundException", (
        f"an asset type lookup of a form type id answered code {code!r}"
    )
    assert message.startswith("Asset type ") and message.endswith(" not found."), (
        f"an asset type lookup of a form type id answered message {message!r}"
    )

    over_limit = name + "q" * (257 - len(name))
    got = _refusal(lambda: glue.get_asset_type(Identifier=over_limit))
    want = (
        "InvalidInputException",
        "1 validation error detected: Value at 'identifier' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    )
    assert got == want, f"a 257-character identifier answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
