"""create-oidc-provider-with-both-subject-type-forms-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-oidc-provider-with-both-subject-type-forms-rejected"
GROUP = "oidc_context_provider"
SERVICES = ["iam"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateOpenIDConnectProvider refuses a context provider naming both SubjectTypeValue and
    SubjectTypeSourceKey and creates no provider; with only the value it creates one carrying it.
    """
    iam = ctx.client("iam")
    host = f"{ctx.unique_name('sim2real-ctxsubj-')}.example.com"
    url = f"https://{host}"
    arn = f"arn:aws:iam::{ctx.account}:oidc-provider/{host}"
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=arn), "NoSuchEntity"))

    both = {"SubjectSourceKey": "sub", "SubjectTypeValue": "user", "SubjectTypeSourceKey": "acct_type"}
    try:
        accepted = iam.create_open_id_connect_provider(
            Url=url, ClientIDList=["badge-app"], ThumbprintList=["71" * 20], ContextProvider=both,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a context provider with both subject-type forms was accepted: {accepted!r}")
    expected = ("InvalidInput", "SubjectType must have exactly one of Value or SourceKey, not both.")
    assert got == expected, f"both subject-type forms gave {got!r}, expected {expected!r}"

    try:
        leaked = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
    except ClientError as exc:
        absent = exc.response["Error"]["Code"]
    else:
        raise AssertionError(f"the refused create still left a provider behind: {leaked.get('Url')!r}")
    assert absent == "NoSuchEntity", f"reading the refused provider gave {absent!r}, expected NoSuchEntity"
    listed = [p["Arn"] for p in iam.list_open_id_connect_providers()["OpenIDConnectProviderList"]
              if p["Arn"] == arn]
    assert listed == [], f"the refused provider is listed: {len(listed)} entr(ies)"

    value_only = {"SubjectSourceKey": "sub", "SubjectTypeValue": "user"}
    created = iam.create_open_id_connect_provider(
        Url=url, ClientIDList=["badge-app"], ThumbprintList=["71" * 20], ContextProvider=value_only,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpenIDConnectProviderArn"]
    assert created == arn, f"the provider was created as {created.split(':')[-1]!r}, expected oidc-provider/{host}"
    stored = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn).get("ContextProvider")
    # Sent without KeyDefinitionList, the context provider reads back with an empty one.
    assert stored == {**value_only, "KeyDefinitionList": []}, (
        f"the created provider carries {stored!r}, expected {value_only!r} with no key mappings"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
