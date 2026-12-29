"""update-parameter-group-below-allowed-range-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-parameter-group-below-allowed-range-rejected"
GROUP = "parameter-groups"
SERVICES = ["dax"]

_PARAM = "record-ttl-millis"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateParameterGroup refuses a TTL one below the lower bound DescribeParameters publishes,
    leaves the stored value as it was, and accepts the bound itself.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_dax_UpdateParameterGroup.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/dax-deploy-cluster.html
    """
    dax = ctx.client("dax")
    group = ctx.unique_name("sim2real-ttlpg-")
    dax.create_parameter_group(ParameterGroupName=group, Description="item ttl bounds")
    ctx.on_cleanup(
        _teardown(lambda g=group: dax.delete_parameter_group(ParameterGroupName=g), "ParameterGroupNotFoundFault")
    )

    before = _param(dax, group)
    allowed = before.get("AllowedValues") or ""
    low_text, sep, _high = allowed.partition("-")
    assert sep and low_text.isdigit(), f"{_PARAM} AllowedValues is not a numeric range: {allowed!r}"
    low = int(low_text)
    assert before["ParameterValue"].isdigit() and int(before["ParameterValue"]) != low, (
        f"{_PARAM} must start away from its lower bound {low}, got {before['ParameterValue']!r}"
    )
    below = str(low - 1)

    code, message = _refusal(
        lambda: dax.update_parameter_group(
            ParameterGroupName=group,
            ParameterNameValues=[{"ParameterName": _PARAM, "ParameterValue": below}],
        )
    )
    assert (code, message) == (
        "InvalidParameterValueException",
        f"value:{below} is outside of range:{allowed}",
    ), f"UpdateParameterGroup with {_PARAM}={below} answered {(code, message)!r}"

    unchanged = _param(dax, group)["ParameterValue"]
    assert unchanged == before["ParameterValue"], (
        f"a refused update changed {_PARAM}: {before['ParameterValue']!r} became {unchanged!r}"
    )

    dax.update_parameter_group(
        ParameterGroupName=group,
        ParameterNameValues=[{"ParameterName": _PARAM, "ParameterValue": str(low)}],
    )
    after = _value_until(dax, group, str(low))
    assert after == str(low), f"{_PARAM} set to its lower bound {low} read back as {after!r}"


def _param(dax, group):
    """The one parameter of ``group`` named ``_PARAM``, paging DescribeParameters to the end."""
    token, found = None, []
    while True:
        page = dax.describe_parameters(ParameterGroupName=group, **({"NextToken": token} if token else {}))
        found += [p for p in page["Parameters"] if p["ParameterName"] == _PARAM]
        token = page.get("NextToken")
        if not token:
            break
    assert len(found) == 1, f"expected one {_PARAM} in {group!r}, found {len(found)}"
    return found[0]


def _value_until(dax, group, want, budget_s=60.0):
    """``_PARAM``'s value polled until it reads ``want`` (an update may land late); the last read otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _param(dax, group)["ParameterValue"]
        if got == want or time.monotonic() >= deadline:
            return got
        time.sleep(2)


def _refusal(call):
    """(code, message) of the refusal ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
