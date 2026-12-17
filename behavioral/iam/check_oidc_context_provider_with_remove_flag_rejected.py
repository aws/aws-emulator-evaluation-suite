"""oidc-context-provider-with-remove-flag-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oidc-context-provider-with-remove-flag-rejected"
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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A request carrying both a ContextProvider and RemoveContextProvider is refused and changes
    nothing; each of the two alone then succeeds.
    """
    iam = ctx.client("iam")
    host = f"{ctx.unique_name('sim2real-ctxboth-')}.example.com"
    arn = iam.create_open_id_connect_provider(
        Url=f"https://{host}", ClientIDList=["kiosk-app"], ThumbprintList=["9e" * 20],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=arn), "NoSuchEntity"))

    # A context provider sent without KeyDefinitionList reads back with an empty one.
    original = {"SubjectSourceKey": "sub", "SubjectTypeValue": "user", "KeyDefinitionList": []}
    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, ContextProvider=original)
    replacement = {"SubjectSourceKey": "client_id", "SubjectTypeValue": "workload",
                   "KeyDefinitionList": [{"SourceKey": "tenant", "TargetKey": "tenant"}]}

    got = _refusal(lambda: iam.update_open_id_connect_provider(
        OpenIDConnectProviderArn=arn, ContextProvider=replacement, RemoveContextProvider=True))
    expected = ("ValidationError",
                "Cannot specify both RemoveContextProvider and ContextProvider in the same update request.")
    assert got == expected, f"ContextProvider with RemoveContextProvider gave {got!r}, expected {expected!r}"

    kept = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn).get("ContextProvider")
    assert kept == original, (
        f"the refused request neither kept nor cleared cleanly: context provider is {kept!r}, "
        f"expected {original!r}"
    )

    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, ContextProvider=replacement)
    replaced = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn).get("ContextProvider")
    assert replaced == replacement, f"the replacement alone reads back {replaced!r}, expected {replacement!r}"

    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, RemoveContextProvider=True)
    cleared = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
    assert "ContextProvider" not in cleared, (
        f"the removal alone left {cleared.get('ContextProvider')!r} on the provider"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
