"""oidc-context-provider-duplicate-target-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oidc-context-provider-duplicate-target-key-rejected"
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
    """A key mapping whose implicit TargetKey (its SourceKey) collides with another mapping's
    explicit TargetKey is refused, and the provider keeps its earlier context provider.
    """
    iam = ctx.client("iam")
    host = f"{ctx.unique_name('sim2real-ctxdup-')}.example.com"
    arn = iam.create_open_id_connect_provider(
        Url=f"https://{host}", ClientIDList=["ledger-app"], ThumbprintList=["5c" * 20],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=arn), "NoSuchEntity"))

    baseline = {"SubjectSourceKey": "sub", "KeyDefinitionList": [{"SourceKey": "org", "TargetKey": "org"}]}
    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, ContextProvider=baseline)
    assert iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn).get("ContextProvider") == baseline, (
        "the baseline context provider did not read back as set"
    )

    # "division" carries no TargetKey, so it maps to "division", which the first entry names too.
    colliding = {"SubjectSourceKey": "sub", "KeyDefinitionList": [
        {"SourceKey": "business_unit", "TargetKey": "division"},
        {"SourceKey": "division"},
    ]}
    got = _refusal(lambda: iam.update_open_id_connect_provider(
        OpenIDConnectProviderArn=arn, ContextProvider=colliding))
    expected = ("InvalidInput", "Duplicate target key found in session context provider key definition.")
    assert got == expected, f"a colliding implicit target key gave {got!r}, expected {expected!r}"

    kept = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn).get("ContextProvider")
    assert kept == baseline, f"the refused update still changed the context provider to {kept!r}"

    # The legal neighbour: the same two sources mapped to distinct targets.
    distinct = {"SubjectSourceKey": "sub", "KeyDefinitionList": [
        {"SourceKey": "business_unit", "TargetKey": "unit"},
        {"SourceKey": "division"},
    ]}
    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, ContextProvider=distinct)
    after = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn).get("ContextProvider")
    expected_after = {"SubjectSourceKey": "sub", "KeyDefinitionList": [
        {"SourceKey": "business_unit", "TargetKey": "unit"},
        {"SourceKey": "division", "TargetKey": "division"},
    ]}
    assert after == expected_after, f"the distinct-target update reads {after!r}, expected {expected_after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
