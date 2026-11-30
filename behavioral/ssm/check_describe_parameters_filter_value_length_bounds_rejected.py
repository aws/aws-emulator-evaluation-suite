"""describe-parameters-filter-value-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-filter-value-length-bounds-rejected"
GROUP = "parameter-search"
SERVICES = ["ssm"]

# The SDK checks the lower bound itself; the service must be the one that refuses.
_RAW = Config(parameter_validation=False)


def _refusal(call):
    """(code, message) of the refusal ``call`` meets; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the service accepted a filter it should refuse: {answer!r}")


def _drop(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _names_matching(ssm, value):
    """Every parameter name that begins with ``value``."""
    found, token = [], None
    while True:
        kw = {
            "ParameterFilters": [{"Key": "Name", "Option": "BeginsWith", "Values": [value]}],
            "MaxResults": 50,
        }
        if token:
            kw["NextToken"] = token
        page = ssm.describe_parameters(**kw)
        found += [p["Name"] for p in page["Parameters"]]
        token = page.get("NextToken")
        if not token:
            return found


def _until_listed(ssm, value, want):
    """Poll the search until it lists exactly ``want``; the index trails a write."""
    hits = []
    for attempt in range(10):
        hits = _names_matching(ssm, value)
        if hits == want:
            return hits
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"a BeginsWith search for {value!r} still listed {hits!r}, not {want!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ParameterFilters value of 1024 characters is accepted, while an empty one and one of
    1025 characters are refused with ValidationException naming the filter-value bounds.
    """
    ssm = ctx.client("ssm", config=_RAW)
    root = "/" + ctx.unique_name("sim2real-pfv-")
    name = f"{root}/needle"
    ssm.put_parameter(
        Name=name, Value="haystack", Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop(ssm, name))

    # A short prefix finds the parameter: the filter is live.
    _until_listed(ssm, f"{root}/nee", [name])

    longest = f"{root}/" + "q" * (1024 - len(root) - 1)
    assert len(longest) == 1024, f"the accepted prefix is {len(longest)} characters, not 1024"
    hits = _names_matching(ssm, longest)
    assert hits == [], f"a 1024-character prefix no name carries matched {hits!r}"

    for value, broken in (("", "at least 1"), (longest + "q", "at most 1024")):
        code, message = _refusal(
            lambda v=value: ssm.describe_parameters(
                ParameterFilters=[{"Key": "Name", "Option": "BeginsWith", "Values": [v]}]
            )
        )
        bounds = (
            "Member must have length less than or equal to 1024, "
            "Member must have length greater than or equal to 1"
        )
        expected = (
            f"1 validation error detected: Value '[{value}]' at 'parameterFilters.1.member.values' "
            f"failed to satisfy constraint: Member must satisfy constraint: [{bounds}]"
        )
        assert code == "ValidationException", (
            f"a {len(value)}-character filter value was refused with {code!r}: {message!r}"
        )
        assert message == expected, (
            f"a {len(value)}-character filter value (bound {broken}) gave message {message!r}"
        )

    # The refusals left the search itself working.
    _until_listed(ssm, name, [name])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
