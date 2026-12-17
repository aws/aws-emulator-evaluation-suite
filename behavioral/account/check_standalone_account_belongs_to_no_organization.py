"""standalone-account-belongs-to-no-organization."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standalone-account-belongs-to-no-organization"
GROUP = "unconfigured-state"
SERVICES = ["account", "organizations"]

NOT_IN_USE = ("AWSOrganizationsNotInUseException", "Your account is not a member of an organization.")


# sweep:never — our sandbox topology cannot verify Organizations at all: every test account is a member of one shared organization, so any result records that topology rather than service behaviour
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "identity:standalone", "phase:standalone", "plane:control", "sweep:never")
def run(ctx) -> None:
    """An account in no organization gets AWSOrganizationsNotInUseException with AWS's exact message from
    DescribeOrganization, ListRoots, ListAccounts and DescribeAccount on itself, while
    ListHandshakesForAccount, which is not organization-scoped, and GetAccountInformation still answer."""
    orgs = ctx.client("organizations")
    own_account_id = ctx.client("account").get_account_information()["AccountId"]

    refusals = {
        "DescribeOrganization": _refusal(orgs.describe_organization),
        "ListRoots": _refusal(orgs.list_roots),
        "ListAccounts": _refusal(orgs.list_accounts),
        "DescribeAccount": _refusal(lambda: orgs.describe_account(AccountId=own_account_id)),
    }
    wrong = {op: got for op, got in refusals.items() if got != NOT_IN_USE}
    assert not wrong, f"expected {NOT_IN_USE!r} from every organization read, got {wrong!r}"

    # Positive control: the handshake surface answers with or without an organization, so the
    # refusals above are the account's standalone state, not an endpoint refusing everything.
    page = orgs.list_handshakes_for_account()
    assert isinstance(page.get("Handshakes"), list), (
        f"ListHandshakesForAccount must answer with a Handshakes list, got {sorted(page)!r}"
    )


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises, because it reports a membership."""
    try:
        result = fn()
    except ClientError as e:
        err = e.response["Error"]
        return err["Code"], err.get("Message")
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected {NOT_IN_USE[0]}, but the call SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
