"""describe-parameters-filter-key-outside-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-filter-key-outside-pattern-rejected"
GROUP = "parameter-search"
SERVICES = ["ssm"]

# The message quotes the model pattern without its anchors.
_KEY_PATTERN = "tag:.+|Name|Type|KeyId|Path|Label|Tier|DataType"


def _refused(call):
    """(code, message) of the error ``call`` raises; raises itself when the call succeeds."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a filter key outside the pattern was accepted: {reply!r}")


def _remove(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _search(ssm, key, option, value):
    """All parameter names one ParameterFilters entry selects, across every page."""
    names, token = [], None
    while True:
        kw = {"ParameterFilters": [{"Key": key, "Option": option, "Values": [value]}]}
        if token:
            kw["NextToken"] = token
        page = ssm.describe_parameters(**kw)
        names.extend(p["Name"] for p in page["Parameters"])
        token = page.get("NextToken")
        if not token:
            return names


def _poll_search(ssm, key, option, value, want):
    """Repeat a search until it returns ``want``; a new parameter reaches the search late."""
    names = []
    for attempt in range(10):
        names = _search(ssm, key, option, value)
        if names == want:
            return
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"filter {key}={value!r} kept selecting {names!r}, expected {want!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeParameters refuses a filter Key outside its pattern, a bare 'tag:' or 'Names', with
    ValidationException quoting the pattern, while 'tag:<key>' and 'Name' select the parameter.
    """
    ssm = ctx.client("ssm")
    marker = ctx.unique_name("pfk")
    name = "/" + ctx.unique_name("sim2real-pfk-") + "/entry"
    ssm.put_parameter(
        Name=name, Value="v1", Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "search-marker", "Value": marker}],
    )
    ctx.on_cleanup(lambda: _remove(ssm, name))

    # The legal neighbours of both refused keys select exactly this parameter.
    _poll_search(ssm, "tag:search-marker", "Equals", marker, [name])
    _poll_search(ssm, "Name", "Equals", name, [name])

    for key, value in (("tag:", marker), ("Names", name)):
        code, message = _refused(
            lambda k=key, v=value: ssm.describe_parameters(
                ParameterFilters=[{"Key": k, "Option": "Equals", "Values": [v]}]
            )
        )
        expected = (
            f"1 validation error detected: Value '{key}' at 'parameterFilters.1.member.key' "
            f"failed to satisfy constraint: Member must satisfy regular expression pattern: "
            f"{_KEY_PATTERN}"
        )
        assert code == "ValidationException", f"filter key {key!r} gave {code!r}: {message!r}"
        assert message == expected, f"filter key {key!r} gave message {message!r}"

    # Still searchable by the valid key once the refusals are done.
    _poll_search(ssm, "tag:search-marker", "Equals", marker, [name])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
