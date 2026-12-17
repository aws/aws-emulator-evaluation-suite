"""oidc-context-provider-update-replaces-whole-and-remove-clears."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oidc-context-provider-update-replaces-whole-and-remove-clears"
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


def _listed_flag(iam, arn: str):
    """The provider's IsTrustedIdentityPropagationEnabled as ListOpenIDConnectProviders shows it."""
    entries = [p for p in iam.list_open_id_connect_providers()["OpenIDConnectProviderList"]
               if p["Arn"] == arn]
    assert len(entries) == 1, f"the provider is listed {len(entries)} times, expected once"
    return entries[0].get("IsTrustedIdentityPropagationEnabled")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateOpenIDConnectProvider replaces the whole context provider (an omitted TargetKey takes
    its SourceKey), leaves client IDs and thumbprints alone, and RemoveContextProvider clears it.
    """
    iam = ctx.client("iam")
    host = f"{ctx.unique_name('sim2real-ctxrepl-')}.example.com"
    thumb = "3f" * 20
    arn = iam.create_open_id_connect_provider(
        Url=f"https://{host}", ClientIDList=["orders-app"], ThumbprintList=[thumb],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=arn), "NoSuchEntity"))

    fresh = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
    assert "ContextProvider" not in fresh, (
        f"a provider created without one reads back a context provider: {fresh.get('ContextProvider')!r}"
    )

    first = {
        "SubjectSourceKey": "sub",
        "SubjectTypeValue": "workload",
        "KeyDefinitionList": [
            {"SourceKey": "cost_center", "TargetKey": "billing"},
            {"SourceKey": "region"},
        ],
    }
    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, ContextProvider=first)
    got = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
    expected_first = {
        "SubjectSourceKey": "sub",
        "SubjectTypeValue": "workload",
        "KeyDefinitionList": [
            {"SourceKey": "cost_center", "TargetKey": "billing"},
            {"SourceKey": "region", "TargetKey": "region"},
        ],
    }
    assert got.get("ContextProvider") == expected_first, (
        f"after the first update the context provider reads {got.get('ContextProvider')!r}, "
        f"expected {expected_first!r}"
    )
    assert _listed_flag(iam, arn) is True, (
        "ListOpenIDConnectProviders does not report trusted identity propagation enabled "
        f"once a context provider is set: {_listed_flag(iam, arn)!r}"
    )

    second = {"SubjectSourceKey": "email", "SubjectTypeSourceKey": "principal_kind",
              "KeyDefinitionList": [{"SourceKey": "team"}]}
    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, ContextProvider=second)
    got = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
    expected_second = {"SubjectSourceKey": "email", "SubjectTypeSourceKey": "principal_kind",
                       "KeyDefinitionList": [{"SourceKey": "team", "TargetKey": "team"}]}
    assert got.get("ContextProvider") == expected_second, (
        f"the second update did not replace the first wholesale: {got.get('ContextProvider')!r}, "
        f"expected {expected_second!r}"
    )
    assert got["ClientIDList"] == ["orders-app"], (
        f"a context-provider update changed the client IDs to {got['ClientIDList']!r}"
    )
    assert got["ThumbprintList"] == [thumb], (
        f"a context-provider update changed the thumbprints to {got['ThumbprintList']!r}"
    )

    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, RemoveContextProvider=True)
    cleared = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
    assert "ContextProvider" not in cleared, (
        f"RemoveContextProvider left {cleared.get('ContextProvider')!r} on the provider"
    )
    assert not _listed_flag(iam, arn), (
        "ListOpenIDConnectProviders still reports trusted identity propagation enabled after "
        f"the context provider was removed: {_listed_flag(iam, arn)!r}"
    )

    # Removing an absent context provider is accepted and leaves the provider as it is.
    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, RemoveContextProvider=True)
    again = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
    assert "ContextProvider" not in again and again["ClientIDList"] == ["orders-app"], (
        f"a second removal changed the provider: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
