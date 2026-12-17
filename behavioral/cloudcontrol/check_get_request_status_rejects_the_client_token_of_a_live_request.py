"""get-request-status-rejects-the-client-token-of-a-live-request."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-request-status-rejects-the-client-token-of-a-live-request"
GROUP = "request-tracking"
SERVICES = ["cloudcontrol"]

PARAMETER_TYPE = "AWS::SSM::Parameter"
FINISHED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(call):
    """(code, message) of the ClientError call() raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _settle(cc, token):
    """Poll GetResourceRequestStatus for token until a finished OperationStatus and return it."""
    deadline = time.monotonic() + 120
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in FINISHED:
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request did not finish within 120s; last event {event!r}")
        time.sleep(1.0)


def _drop_parameter(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _listed_tokens(cc):
    """Every RequestToken ListResourceRequests reports for finished CREATE requests."""
    kwargs = {
        "ResourceRequestStatusFilter": {"Operations": ["CREATE"], "OperationStatuses": ["SUCCESS"]},
        "MaxResults": 100,
    }
    tokens = set()
    for _ in range(40):
        page = cc.list_resource_requests(**kwargs)
        tokens.update(s["RequestToken"] for s in page["ResourceRequestStatusSummaries"])
        if not page.get("NextToken"):
            return tokens
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("ListResourceRequests kept returning a NextToken after 40 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A request is tracked only by the RequestToken its ProgressEvent carries: GetResourceRequestStatus
    refuses the caller's own ClientToken with RequestTokenNotFoundException, while that ClientToken
    replayed on CreateResource hands back the same RequestToken.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-manage-requests.html
    """
    cc = ctx.client("cloudcontrol")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-behav-ccct-")
    client_token = str(uuid.uuid4())
    desired = json.dumps({
        "Name": name, "Type": "String", "Value": "tracked",
        "Tags": {"sim2real": CHECK},
    })

    first = cc.create_resource(
        TypeName=PARAMETER_TYPE, DesiredState=desired, ClientToken=client_token
    )["ProgressEvent"]
    ctx.on_cleanup(lambda n=name: _drop_parameter(ssm, n))
    request_token = first["RequestToken"]
    assert UUID.fullmatch(request_token), (
        f"CreateResource returned RequestToken {request_token!r}, not a UUID"
    )
    assert request_token != client_token, (
        "CreateResource returned the caller's ClientToken as its RequestToken"
    )

    # Positive control: the RequestToken from the ProgressEvent tracks the request.
    done = _settle(cc, request_token)
    assert done["OperationStatus"] == "SUCCESS", (
        f"the create ended {done['OperationStatus']!r} ({done.get('ErrorCode')!r}), expected SUCCESS"
    )
    assert done["RequestToken"] == request_token, "GetResourceRequestStatus echoed another token"
    assert (done["Operation"], done["TypeName"], done["Identifier"]) == (
        "CREATE", PARAMETER_TYPE, name
    ), f"the tracked request reads {done!r}"

    # The ClientToken names the same request to CreateResource, but is no RequestToken.
    code, message = _refusal(lambda: cc.get_resource_request_status(RequestToken=client_token))
    assert code == "RequestTokenNotFoundException", (
        f"GetResourceRequestStatus with the ClientToken answered {code!r}: {message!r}"
    )
    assert (
        message.startswith("Request with token ")
        and message.endswith(" was not found")
        and client_token in message
    ), f"the RequestTokenNotFoundException message {message!r} does not name the unknown token"

    deadline = time.monotonic() + 60
    listed = _listed_tokens(cc)
    while request_token not in listed:
        if time.monotonic() > deadline:
            raise AssertionError("ListResourceRequests never listed the finished create's RequestToken")
        time.sleep(2.0)
        listed = _listed_tokens(cc)
    assert client_token not in listed, "ListResourceRequests lists the ClientToken as a RequestToken"

    replay = cc.create_resource(
        TypeName=PARAMETER_TYPE, DesiredState=desired, ClientToken=client_token
    )["ProgressEvent"]
    assert replay["RequestToken"] == request_token, (
        "replaying CreateResource with the same ClientToken and DesiredState returned a different "
        "RequestToken"
    )

    stored = ssm.get_parameter(Name=name)["Parameter"]
    assert (stored["Value"], stored["Version"]) == ("tracked", 1), (
        f"the parameter reads value {stored['Value']!r} version {stored['Version']!r}, "
        f"expected 'tracked' at version 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
