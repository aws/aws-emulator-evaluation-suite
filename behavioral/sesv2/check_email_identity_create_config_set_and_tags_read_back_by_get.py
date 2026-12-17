"""email-identity-create-config-set-and-tags-read-back-by-get."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "email-identity-create-config-set-and-tags-read-back-by-get"
GROUP = "identity"
SERVICES = ["sesv2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _by_key(tag_list):
    return sorted(tag_list, key=lambda t: t["Key"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetEmailIdentity returns the ConfigurationSetName and Tags CreateEmailIdentity set, and a twin
    identity created with neither reads back with no configuration set and no tags.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/managing-configuration-sets-default-returning.html
    """
    sesv2 = ctx.client("sesv2")

    config_set = ctx.unique_name("sim2real-eics-")
    sesv2.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set), "NotFoundException"
    ))

    domain = f"{ctx.unique_name('sim2real-eid-').lower()}.example.com"
    sent_tags = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "stream", "Value": "receipts"},
    ]
    created = sesv2.create_email_identity(
        EmailIdentity=domain, ConfigurationSetName=config_set, Tags=sent_tags
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_email_identity(EmailIdentity=domain), "NotFoundException"
    ))
    assert created["IdentityType"] == "DOMAIN", (
        f"CreateEmailIdentity IdentityType = {created['IdentityType']!r} for a domain, expected 'DOMAIN'"
    )

    twin = f"{ctx.unique_name('sim2real-eid-').lower()}.example.com"
    sesv2.create_email_identity(EmailIdentity=twin)
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_email_identity(EmailIdentity=twin), "NotFoundException"
    ))

    got = sesv2.get_email_identity(EmailIdentity=domain)
    assert got["IdentityType"] == "DOMAIN", f"GetEmailIdentity IdentityType = {got['IdentityType']!r}"
    assert got.get("ConfigurationSetName") == config_set, (
        f"GetEmailIdentity ConfigurationSetName = {got.get('ConfigurationSetName')!r}, "
        f"the create set {config_set!r}"
    )
    assert _by_key(got.get("Tags", [])) == _by_key(sent_tags), (
        f"GetEmailIdentity Tags = {got.get('Tags')!r}, the create set {sent_tags!r}"
    )

    bare = sesv2.get_email_identity(EmailIdentity=twin)
    assert "ConfigurationSetName" not in bare, (
        f"an identity created without a configuration set reads ConfigurationSetName "
        f"{bare.get('ConfigurationSetName')!r}"
    )
    assert bare.get("Tags", []) == [], f"an identity created without tags reads Tags {bare.get('Tags')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
