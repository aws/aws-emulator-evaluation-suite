"""list-security-configurations-unissued-marker-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-security-configurations-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["emr"]

# An opaque token shaped like a paging marker that no ListSecurityConfigurations call returned.
_UNISSUED = "c2ltMnJlYWwtbWFya2VyLW5ldmVyLWlzc3VlZA=="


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
    raise AssertionError(f"an unissued Marker was accepted; the call returned {result!r}")


def _drop_config(emr, name):
    """Delete one security configuration; only its not-found answer counts as already gone."""
    def undo():
        try:
            emr.delete_security_configuration(Name=name)
        except ClientError as exc:
            if exc.response.get("ErrorCode") != "ResourceNotFound":
                raise
    return undo


def _names_in_full_walk(emr):
    """Every name a Marker-following walk of ListSecurityConfigurations yields, with repeats kept."""
    names, marker = [], None
    for _ in range(200):
        kwargs = {"Marker": marker} if marker else {}
        page = emr.list_security_configurations(**kwargs)
        names.extend(c["Name"] for c in page["SecurityConfigurations"])
        marker = page.get("Marker")
        if not marker:
            return names
    raise AssertionError("ListSecurityConfigurations kept returning a Marker after 200 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSecurityConfigurations refuses a Marker no call issued, while the same call without a
    Marker succeeds and lists the caller's configuration exactly once, before and after the refusal.

    A page holds 50 configurations and takes no page size, so one never yields an issued Marker.
    """
    emr = ctx.client("emr")
    name = ctx.unique_name("sim2real-emr-secconf-page-")
    doc = {"EncryptionConfiguration": {"EnableInTransitEncryption": False,
                                       "EnableAtRestEncryption": False}}

    emr.create_security_configuration(Name=name, SecurityConfiguration=json.dumps(doc))
    ctx.on_cleanup(_drop_config(emr, name))

    before = _names_in_full_walk(emr)
    assert before.count(name) == 1, (
        f"the walk listed the created configuration {before.count(name)} times, expected once"
    )

    got = _refusal(lambda: emr.list_security_configurations(Marker=_UNISSUED))
    assert got == ("InvalidRequestException", 400, f"Marker '{_UNISSUED}' is not valid.", "MalformedMarker"), (
        f"an unissued Marker drew {got!r}"
    )

    after = _names_in_full_walk(emr)
    assert after.count(name) == 1, (
        f"after the refused page the walk listed the configuration {after.count(name)} times"
    )
    described = emr.describe_security_configuration(Name=name)
    assert json.loads(described["SecurityConfiguration"]) == doc, (
        f"the configuration changed across the refused page: {described['SecurityConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
