"""invoke-rest-api-method-refused-before-environment-lookup."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-rest-api-method-refused-before-environment-lookup"
GROUP = "invoke-rest-api"
SERVICES = ["mwaa"]

_PATH = "/dags"
_ALLOWED_METHODS = ("GET", "PUT", "POST", "PATCH", "DELETE")
# Real HTTP methods outside the allowed set, and a token that is no HTTP method at all.
_REFUSED_METHODS = ("HEAD", "OPTIONS", "FETCH")
# One character past the documented 64-character maximum for Path.
_PATH_TOO_LONG = "/dags/" + "c" * 59


def _refusal(fn) -> tuple[int, str, str]:
    """HTTP status, Error.Code and Error.Message of the refusal ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected InvokeRestApi to be refused, but it answered {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeRestApi refuses a Method outside GET, PUT, POST, PATCH and DELETE before it looks up
    the environment, while each of those five reaches the lookup; an over-long Path is not
    refused there.

    Reference: https://docs.aws.amazon.com/mwaa/latest/API/API_InvokeRestApi.html
    """
    mwaa = ctx.client("mwaa")
    absent = ctx.unique_name("sim2real-restapi-absent-")
    assert len(_PATH_TOO_LONG) == 65, f"over-long path has {len(_PATH_TOO_LONG)} characters"

    for method in _REFUSED_METHODS:
        refused = _refusal(
            lambda m=method: mwaa.invoke_rest_api(Name=absent, Path=_PATH, Method=m)
        )
        assert refused == (400, "ValidationException", "This is not a valid HTTP method."), (
            f"Method {method} on an environment that does not exist answered {refused!r}"
        )

    # The legal neighbours: each allowed Method gets past validation to the environment lookup.
    for method in _ALLOWED_METHODS:
        allowed = _refusal(
            lambda m=method: mwaa.invoke_rest_api(Name=absent, Path=_PATH, Method=m)
        )
        assert allowed == (404, "ResourceNotFoundException", "Environment not found"), (
            f"Method {method} on an environment that does not exist answered {allowed!r}"
        )

    long_path = _refusal(
        lambda: mwaa.invoke_rest_api(Name=absent, Path=_PATH_TOO_LONG, Method="GET")
    )
    assert long_path == (404, "ResourceNotFoundException", "Environment not found"), (
        f"a 65-character Path on an environment that does not exist answered {long_path!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
