"""ssm-parameter-policy-with-an-invalid-attribute-value-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssm-parameter-policy-with-an-invalid-attribute-value-rejected"
GROUP = "parameter-policies"
SERVICES = ['ssm']


def _expect_error(fn, code, message):
    """Assert ``fn()`` raises exactly ``(code, message)``; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {(code, message)!r}, but the call succeeded: {result!r}")


_BAD_TIMESTAMP = ("InvalidPolicyAttributeException", "Invalid timestamp format: tomorrow.")
_BAD_UNIT = ("InvalidPolicyAttributeException", "Supported time units: DAYS HOURS")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutParameter refuses an Expiration whose Timestamp is not a date-time and a notification
    whose Unit is not Days or Hours, with InvalidPolicyAttributeException; no parameter is created.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-policies.html
    """
    ssm = ctx.client("ssm")
    base = "/" + ctx.unique_name("sim2real-behav-polattr-")
    good = base + "-ok"
    bad_ts = base + "-ts"
    bad_unit = base + "-unit"
    # Removed whether or not each put held, so a wrongly accepted one does not leak.
    ctx.on_cleanup(lambda: ssm.delete_parameters(Names=[good, bad_ts, bad_unit]))

    # Positive control: a well-formed Expiration policy is accepted.
    ssm.put_parameter(Name=good, Value="v", Type="String", Tier="Advanced",
                       Policies=json.dumps([{"Type": "Expiration", "Version": "1.0",
                                             "Attributes": {"Timestamp": "2030-01-01T00:00:00.000Z"}}]))
    stored = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Values": [good]}])["Parameters"]
    assert len(stored) == 1 and stored[0]["Policies"][0]["PolicyType"] == "Expiration", (
        f"the positive control's Expiration policy did not stick: {stored!r}"
    )

    _expect_error(lambda: ssm.put_parameter(
        Name=bad_ts, Value="v", Type="String", Tier="Advanced",
        Policies=json.dumps([{"Type": "Expiration", "Version": "1.0",
                              "Attributes": {"Timestamp": "tomorrow"}}])), *_BAD_TIMESTAMP)
    _expect_error(lambda: ssm.put_parameter(
        Name=bad_unit, Value="v", Type="String", Tier="Advanced",
        Policies=json.dumps([{"Type": "NoChangeNotification", "Version": "1.0",
                              "Attributes": {"After": "2", "Unit": "Weeks"}}])), *_BAD_UNIT)

    missing = ssm.get_parameters(Names=[bad_ts, bad_unit])["InvalidParameters"]
    assert sorted(missing) == sorted([bad_ts, bad_unit]), (
        f"a refused put must create nothing; {[bad_ts, bad_unit]} read {missing!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
