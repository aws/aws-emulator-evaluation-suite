"""batch-delete-tax-registration-exceeds-max-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-tax-registration-exceeds-max-rejected"
GROUP = "error-semantics"
SERVICES = ["taxsettings"]


# sweep:never — its positive control deletes the account's own tax registration, which a run cannot restore
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:taxsettings-primary-registration", "sweep:never")
def run(ctx) -> None:
    """BatchDeleteTaxRegistration refuses six accountIds, above the declared maximum of 5, with ValidationException
    and its exact message; a request naming only the caller's account is not refused on list length."""
    ts = ctx.client("taxsettings")

    dummy_ids = [f"10000000000{i}" for i in range(6)]
    assert all(len(i) == 12 for i in dummy_ids)

    code, message = _error(lambda: ts.batch_delete_tax_registration(accountIds=dummy_ids))
    assert code == "ValidationException", f"expected ValidationException for a 6-item list, got {code!r}"
    expected = (
        "1 validation error detected: Value at 'accountIds' failed to satisfy constraint: "
        "Member must have length less than or equal to 5"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    # Positive control: a request within the [1, 5] cardinality limit, using the
    # caller's own (well-formed, real) account, is never rejected on cardinality
    # grounds. Any per-account business failure is reported inside `errors`, not
    # as a top-level ValidationException -- proving the earlier rejection was
    # about list length, not about the operation being unconditionally broken.
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    try:
        resp = ts.batch_delete_tax_registration(accountIds=[account_id])
        errors = resp["errors"]
        assert len(errors) <= 1, (
            f"a request naming exactly one account can report at most one "
            f"per-account error, got {len(errors)}: {errors!r}"
        )
        for err in errors:
            assert err["accountId"] == account_id, (
                f"a per-account error must name the account the request asked "
                f"about, got accountId={err.get('accountId')!r} for a request "
                f"naming {account_id!r}"
            )
    except ClientError as exc:
        assert exc.response["Error"]["Code"] != "ValidationException", (
            f"single valid account should not hit a cardinality ValidationException, "
            f"got {exc.response['Error']['Code']!r}"
        )


def _error(fn):
    """The rejected call's (code, message); an unexpected success raises, so an emulator that
    accepts what AWS refuses never reads as a code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
