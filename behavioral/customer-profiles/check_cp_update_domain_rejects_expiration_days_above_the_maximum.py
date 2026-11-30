"""cp-update-domain-rejects-expiration-days-above-the-maximum."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-update-domain-rejects-expiration-days-above-the-maximum"
GROUP = "domain-config-rejection"
SERVICES = ["customer-profiles"]


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator
    accepting input real AWS rejects is the strongest signal there is, and a sentinel
    would mask it as something that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDomain shares CreateDomain's 1098-day ceiling on DefaultExpirationDays: a
    rejected 1099 raises BadRequestException with the exact validation message and leaves
    the domain's prior value and LastUpdatedAt untouched, not partially applied.
    """
    cp = ctx.client("customer-profiles")

    name = ctx.unique_name("sim2real-behav-cp-")
    cp.create_domain(
        DomainName=name, DefaultExpirationDays=366, Tags={"sim2real:managed": "true"}
    )
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))

    # Positive control: UpdateDomain accepts the same ceiling, so "rejects 1099" is not
    # "rejects every UpdateDomain".
    updated = cp.update_domain(DomainName=name, DefaultExpirationDays=1098)
    assert updated["DefaultExpirationDays"] == 1098, (
        f"the control update echoed DefaultExpirationDays {updated['DefaultExpirationDays']!r}, "
        f"expected the maximum 1098"
    )
    settled_last_updated_at = updated["LastUpdatedAt"]

    # Break exactly one thing: one past the maximum.
    got = _error(lambda: cp.update_domain(DomainName=name, DefaultExpirationDays=1099))
    expected_message = (
        "1 validation error detected: Value '1099' at 'defaultExpirationDays' failed to "
        "satisfy constraint: Member must have value less than or equal to 1098"
    )
    assert got == ("BadRequestException", expected_message), (
        f"UpdateDomain(DefaultExpirationDays=1099) raised {got!r}; real AWS enforces the same "
        f"1098-day ceiling as CreateDomain and rejects it with "
        f"('BadRequestException', {expected_message!r})"
    )

    after = cp.get_domain(DomainName=name)
    assert after["DefaultExpirationDays"] == 1098, (
        f"GetDomain reports DefaultExpirationDays {after['DefaultExpirationDays']!r} after the "
        f"rejected update to 1099, expected the pre-update value 1098 to survive untouched"
    )
    assert after["LastUpdatedAt"] == settled_last_updated_at, (
        f"GetDomain reports LastUpdatedAt {after['LastUpdatedAt']!r} after the rejected update "
        f"to 1099, expected it still at {settled_last_updated_at!r} from the last accepted "
        f"update: a rejected UpdateDomain call must not touch any persisted field, not just "
        f"the one the validation error names"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
