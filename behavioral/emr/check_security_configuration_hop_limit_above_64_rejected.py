"""security-configuration-hop-limit-above-64-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-configuration-hop-limit-above-64-rejected"
GROUP = "security-configuration"
SERVICES = ["emr"]


def _imds(hops):
    return json.dumps({"InstanceMetadataServiceConfiguration": {
        "MinimumInstanceMetadataServiceVersion": 2, "HttpPutResponseHopLimit": hops}})


def _refusal(fn):
    """(Error.Code, HTTP status, Error.Message, modeled ErrorCode) of what ``fn`` raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message", ""),
            exc.response.get("ErrorCode"),
        )
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _drop_config(emr, name):
    """Delete one security configuration; only its not-found answer counts as already gone."""
    def undo():
        try:
            emr.delete_security_configuration(Name=name)
        except ClientError as exc:
            if exc.response.get("ErrorCode") != "ResourceNotFound":
                raise
    return undo


def _listed_names(emr):
    return {
        c["Name"]
        for page in emr.get_paginator("list_security_configurations").paginate()
        for c in page["SecurityConfigurations"]
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A security configuration's HttpPutResponseHopLimit is bounded at 64: 64 is stored as given,
    65 is refused and leaves no configuration under that name.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr = ctx.client("emr")
    at_limit = ctx.unique_name("sim2real-emr-secconf-hop64-")
    past_limit = ctx.unique_name("sim2real-emr-secconf-hop65-")

    emr.create_security_configuration(Name=at_limit, SecurityConfiguration=_imds(64))
    ctx.on_cleanup(_drop_config(emr, at_limit))
    stored = json.loads(emr.describe_security_configuration(Name=at_limit)["SecurityConfiguration"])
    hops = stored["InstanceMetadataServiceConfiguration"]["HttpPutResponseHopLimit"]
    assert hops == 64, f"the hop limit at the bound came back as {hops!r}, expected 64"

    # Registered first so a wrongly accepted create is still deleted.
    ctx.on_cleanup(_drop_config(emr, past_limit))
    got = _refusal(lambda: emr.create_security_configuration(
        Name=past_limit, SecurityConfiguration=_imds(65)))
    assert got == (
        "InvalidRequestException", 400,
        "Invalid security configuration; instance value (65) is not allowed; "
        "maximum allowed value is: 64.",
        "INVALID_SECURITY_CONFIGURATION",
    ), (
        f"a hop limit of 65 drew {got!r}"
    )

    code, status, message, error_code = _refusal(
        lambda: emr.describe_security_configuration(Name=past_limit))
    template = message.replace(past_limit, "<name>")
    assert (code, status, template, error_code) == (
        "InvalidRequestException", 400,
        'Security configuration with name "<name>" does not exist.', "ResourceNotFound",
    ), f"describing the refused name drew {(code, status, template, error_code)!r}"
    names = _listed_names(emr)
    assert past_limit not in names, "the refused configuration is listed"
    assert at_limit in names, "the configuration at the bound is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
