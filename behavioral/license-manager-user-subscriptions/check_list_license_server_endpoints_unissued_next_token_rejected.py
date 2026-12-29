"""list-license-server-endpoints-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-license-server-endpoints-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["license-manager-user-subscriptions"]

_SLR_SERVICE = "license-manager-user-subscriptions.amazonaws.com"


def _refusal(call):
    """The (code, message) a refused call returns; a call that is accepted fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _service_role_ready(ctx, lmus) -> None:
    """Create the service's linked role when it is absent and wait, a bounded number of reads,
    until the service stops refusing calls for its absence."""
    iam = ctx.client("iam")
    try:
        iam.create_service_linked_role(AWSServiceName=_SLR_SERVICE)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise
    for attempt in range(10):
        try:
            lmus.list_license_server_endpoints(MaxResults=1)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("the service still reports its linked role absent after 10 bounded reads")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLicenseServerEndpoints refuses a NextToken it never issued, while the same request
    without the token succeeds."""
    lmus = ctx.client("license-manager-user-subscriptions")
    _service_role_ready(ctx, lmus)

    first = lmus.list_license_server_endpoints(MaxResults=5)
    assert isinstance(first.get("LicenseServerEndpoints"), list), (
        f"the untokened page carried no endpoint list: {first!r}"
    )

    forged = ctx.unique_name("sim2realforgedtoken")
    code, message = _refusal(
        lambda: lmus.list_license_server_endpoints(MaxResults=5, NextToken=forged)
    )
    assert code == "ValidationException", f"an unissued NextToken gave code {code!r}"
    assert message == f"Invalid value for NextToken: {forged}.", (
        f"an unissued NextToken was refused with {message!r}"
    )

    again = lmus.list_license_server_endpoints(MaxResults=5)
    assert isinstance(again.get("LicenseServerEndpoints"), list), (
        f"after the refusal the untokened request no longer succeeds: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
