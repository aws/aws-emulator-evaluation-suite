"""contact-list-create-topics-description-tags-read-back."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "contact-list-create-topics-description-tags-read-back"
GROUP = "contact-lists"
SERVICES = ["sesv2"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _contact_list_names(ses) -> list[str]:
    names, token = [], None
    while True:
        page = ses.list_contact_lists(**({"NextToken": token} if token else {}))
        names.extend(c["ContactListName"] for c in page.get("ContactLists", []))
        token = page.get("NextToken")
        if not token:
            return names


@tags("resource:account-singleton:sesv2-contact-list", "axis:happy-path", "cap:c1",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetContactList returns the description, each topic's fields and the tags
    CreateContactList was given, and ListContactLists names the new list.
    """
    ses = ctx.client("sesv2")
    name = ctx.unique_name("sim2real-clist-echo-")
    topics = [
        {
            "TopicName": "release-notes",
            "DisplayName": "Release notes",
            "Description": "Monthly product release notes",
            "DefaultSubscriptionStatus": "OPT_IN",
        },
        {
            "TopicName": "offers",
            "DisplayName": "Offers",
            "Description": "Occasional offers",
            "DefaultSubscriptionStatus": "OPT_OUT",
        },
    ]
    description = "Readers of Example Corp updates"
    sent_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "owner", "Value": "marketing"}]

    ses.create_contact_list(
        ContactListName=name, Topics=topics, Description=description, Tags=sent_tags
    )
    ctx.on_cleanup(_teardown(
        lambda n=name: ses.delete_contact_list(ContactListName=n), "NotFoundException"
    ))

    got = ses.get_contact_list(ContactListName=name)
    assert got.get("ContactListName") == name, (
        f"ContactListName read back as {got.get('ContactListName')!r}, sent {name!r}"
    )
    assert got.get("Description") == description, (
        f"Description read back as {got.get('Description')!r}, sent {description!r}"
    )
    read_topics = sorted(got.get("Topics", []), key=lambda t: t["TopicName"])
    assert read_topics == sorted(topics, key=lambda t: t["TopicName"]), (
        f"Topics read back as {read_topics!r}, sent {topics!r}"
    )
    read_tags = sorted(got.get("Tags", []), key=lambda t: t["Key"])
    assert read_tags == sorted(sent_tags, key=lambda t: t["Key"]), (
        f"Tags read back as {read_tags!r}, sent {sent_tags!r}"
    )
    created, updated = got.get("CreatedTimestamp"), got.get("LastUpdatedTimestamp")
    assert created is not None and updated is not None and created <= updated, (
        f"CreatedTimestamp {created!r} and LastUpdatedTimestamp {updated!r} are not an ordered pair"
    )

    listed = _contact_list_names(ses)
    assert name in listed, f"ListContactLists named {listed!r}, not the new list {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
