"""put-parameter-without-overwrite-on-an-existing-flag-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-parameter-without-overwrite-on-an-existing-flag-rejected"
GROUP = "parameter-versioning"
SERVICES = ["ssm"]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A PutParameter without Overwrite onto an existing name is refused with the exact
    ParameterAlreadyExists message, burns no version and adds no history entry; the overwrite
    that follows is what GetParameterHistory then serves, oldest version first.
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-flint-") + "/prod/quartz-latency-mode"
    first = ssm.put_parameter(
        Name=name,
        Value="degraded",
        Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ctx.client("ssm").delete_parameter(Name=name))
    assert first["Version"] == 1, f"the first write should be Version 1, got {first!r}"

    code, message = _client_error(
        lambda: ssm.put_parameter(Name=name, Value="healthy", Type="String")
    )
    assert code == "ParameterAlreadyExists", (
        f"a write without Overwrite onto an existing name should be refused ParameterAlreadyExists, "
        f"got {code!r}"
    )
    assert message == (
        "The parameter already exists. To overwrite this value, set the overwrite option in "
        "the request to true."
    ), f"unexpected message {message!r}"

    p = ssm.get_parameter(Name=name)["Parameter"]
    assert (p["Value"], p["Version"]) == ("degraded", 1), (
        f"the refused write changed the flag: (Value, Version) = {(p['Value'], p['Version'])!r}"
    )
    rejected_history = [h["Version"] for h in ssm.get_parameter_history(Name=name)["Parameters"]]
    assert rejected_history == [1], (
        f"the refused write must burn no version and add no history entry, got {rejected_history!r}"
    )

    fixed = ssm.put_parameter(Name=name, Value="healthy", Overwrite=True)
    assert fixed["Version"] == 2, f"the overwrite should return Version 2, got {fixed!r}"
    p = ssm.get_parameter(Name=name)["Parameter"]
    assert (p["Value"], p["Version"]) == ("healthy", 2), (
        f"after the fix GetParameter serves {(p['Value'], p['Version'])!r}"
    )
    hist = []
    for page in ssm.get_paginator("get_parameter_history").paginate(Name=name):
        hist.extend((h["Version"], h["Value"]) for h in page.get("Parameters", []))
    assert hist == [(1, "degraded"), (2, "healthy")], (
        f"GetParameterHistory must return versions oldest first without client-side sorting, "
        f"got {hist!r}"
    )


def _client_error(fn):
    """The (code, message) of the ClientError fn() raises; RAISES when the call succeeds,
    never returns a sentinel."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
