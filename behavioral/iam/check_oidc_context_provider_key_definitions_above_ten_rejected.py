"""oidc-context-provider-key-definitions-above-ten-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oidc-context-provider-key-definitions-above-ten-rejected"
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


def _mappings(count: int) -> list[dict]:
    return [{"SourceKey": f"claim{i}", "TargetKey": f"ctx{i}"} for i in range(count)]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A context provider takes at most 10 key mappings: 10 are stored in order, 11 are refused
    and the stored 10 stay as they were.
    """
    iam = ctx.client("iam")
    host = f"{ctx.unique_name('sim2real-ctxkeys-')}.example.com"
    arn = iam.create_open_id_connect_provider(
        Url=f"https://{host}", ClientIDList=["fleet-app"], ThumbprintList=["d4" * 20],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=arn), "NoSuchEntity"))

    at_limit = {"SubjectSourceKey": "sub", "KeyDefinitionList": _mappings(10)}
    iam.update_open_id_connect_provider(OpenIDConnectProviderArn=arn, ContextProvider=at_limit)
    stored = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn).get("ContextProvider")
    assert stored == at_limit, f"ten mappings read back as {stored!r}, expected {at_limit!r}"

    over = {"SubjectSourceKey": "sub", "KeyDefinitionList": _mappings(11)}
    got = _refusal(lambda: iam.update_open_id_connect_provider(
        OpenIDConnectProviderArn=arn, ContextProvider=over))
    expected = ("ValidationError",
                "1 validation error detected: Value at 'contextProvider.keyDefinitionList' failed to "
                "satisfy constraint: Member must have length less than or equal to 10")
    assert got == expected, f"eleven mappings gave {got!r}, expected {expected!r}"

    kept = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn).get("ContextProvider")
    assert kept == at_limit, (
        f"the refused eleven-mapping update changed the stored context provider to {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
