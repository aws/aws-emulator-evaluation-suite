"""immutable-log-stream-served-by-create-read-list-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "immutable-log-stream-served-by-create-read-list-and-delete"
GROUP = "provisioning-type"
SERVICES = ["cloudcontrol", "cloudformation", "logs"]

STREAM_TYPE = "AWS::Logs::LogStream"
_REQUEST_WAIT_S = 180.0
_EVENT_WAIT_S = 60.0
_TERMINAL = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
_TYPE_PAGES = 30


def _registry_names(cfn, provisioning_type):
    """Names of public resource types the registry lists under ``provisioning_type``."""
    names = set()
    kwargs = {
        "Type": "RESOURCE",
        "Visibility": "PUBLIC",
        "ProvisioningType": provisioning_type,
        "MaxResults": 100,
    }
    for _ in range(_TYPE_PAGES):
        page = cfn.list_types(**kwargs)
        names.update(t["TypeName"] for t in page.get("TypeSummaries", []))
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ListTypes {provisioning_type} still paging after {_TYPE_PAGES} pages")


def _terminal(cc, token):
    stop = time.monotonic() + _REQUEST_WAIT_S
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _TERMINAL:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request not terminal after {_REQUEST_WAIT_S}s: {event!r}")
        time.sleep(2.0)


def _listed_identifiers(cc, group):
    found = []
    kwargs = {"TypeName": STREAM_TYPE, "ResourceModel": json.dumps({"LogGroupName": group})}
    while True:
        page = cc.list_resources(**kwargs)
        found.extend(d["Identifier"] for d in page.get("ResourceDescriptions", []))
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _stream_names(logs, group, prefix):
    return [
        s["logStreamName"]
        for s in logs.describe_log_streams(
            logGroupName=group, logStreamNamePrefix=prefix
        ).get("logStreams", [])
    ]


def _drop_group(logs, group):
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A type the registry lists as IMMUTABLE is still provisionable: Cloud Control creates,
    reads, lists and deletes an AWS::Logs::LogStream that CloudWatch Logs accepts events into.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-types.html
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")

    immutable = _registry_names(cfn, "IMMUTABLE")
    assert STREAM_TYPE in immutable, (
        f"{STREAM_TYPE} is missing from the {len(immutable)} public IMMUTABLE resource types"
    )
    detail = cfn.describe_type(Type="RESOURCE", TypeName=STREAM_TYPE)
    assert detail["ProvisioningType"] == "IMMUTABLE", (
        f"DescribeType reports {STREAM_TYPE} as {detail['ProvisioningType']!r}"
    )

    group = ctx.unique_name("sim2real-xsvc-cclogs-g-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, group))
    stream = ctx.unique_name("sim2real-xsvc-cclogs-s-")

    created = _terminal(
        cc,
        cc.create_resource(
            TypeName=STREAM_TYPE,
            DesiredState=json.dumps({"LogGroupName": group, "LogStreamName": stream}),
        )["ProgressEvent"]["RequestToken"],
    )
    assert created["OperationStatus"] == "SUCCESS", f"create of {STREAM_TYPE} ended {created!r}"
    identifier = created["Identifier"]
    assert identifier == f"{group}|{stream}", (
        f"the stream's identifier is {identifier!r}, expected the group and stream names "
        f"joined by '|'"
    )

    assert _stream_names(logs, group, stream) == [stream], (
        f"CloudWatch Logs lists {_stream_names(logs, group, stream)!r} under the group"
    )
    stamp = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": stamp, "message": "provisioned-through-cloud-control"}],
    )
    stop = time.monotonic() + _EVENT_WAIT_S
    while True:
        events = logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True
        )["events"]
        if events:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"no event readable from the stream after {_EVENT_WAIT_S}s")
        time.sleep(2.0)
    assert [e["message"] for e in events] == ["provisioned-through-cloud-control"], (
        f"the stream returned {events!r}"
    )

    model = json.loads(
        cc.get_resource(TypeName=STREAM_TYPE, Identifier=identifier)["ResourceDescription"][
            "Properties"
        ]
    )
    assert (model.get("LogGroupName"), model.get("LogStreamName")) == (group, stream), (
        f"GetResource returned the model {model!r}"
    )
    listed = _listed_identifiers(cc, group)
    assert listed == [identifier], f"ListResources for the group returned {listed!r}"

    deleted = _terminal(
        cc,
        cc.delete_resource(TypeName=STREAM_TYPE, Identifier=identifier)["ProgressEvent"][
            "RequestToken"
        ],
    )
    assert deleted["OperationStatus"] == "SUCCESS", f"delete of {STREAM_TYPE} ended {deleted!r}"
    assert _stream_names(logs, group, stream) == [], (
        f"CloudWatch Logs still lists {_stream_names(logs, group, stream)!r} after the delete"
    )
    try:
        gone = logs.get_log_events(logGroupName=group, logStreamName=stream)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert gone == ("ResourceNotFoundException", "The specified log stream does not exist."), (
        f"reading the deleted stream answered {gone!r}"
    )
    try:
        still = cc.get_resource(TypeName=STREAM_TYPE, Identifier=identifier)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"GetResource still returned the deleted stream: {still!r}")
    assert code == "ResourceNotFoundException", (
        f"GetResource on the deleted stream answered {code!r}"
    )
    primary = json.dumps(
        {"/properties/LogGroupName": group, "/properties/LogStreamName": stream},
        separators=(",", ":"),
    )
    # The handler's request token sits between these two fixed parts.
    not_found_prefix = (
        f"{STREAM_TYPE} Handler returned status FAILED: Resource of type '{STREAM_TYPE}' "
        f"with identifier '{primary}' was not found. (HandlerErrorCode: NotFound, RequestToken: "
    )
    assert message.startswith(not_found_prefix) and message.endswith(")"), (
        f"GetResource on the deleted stream answered the message {message!r}"
    )
    try:
        written = logs.put_log_events(
            logGroupName=group,
            logStreamName=stream,
            logEvents=[{"timestamp": int(time.time() * 1000), "message": "after-delete"}],
        )
    except ClientError as exc:
        written = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert written == (
        "ResourceNotFoundException",
        "The specified log stream does not exist.",
    ), f"writing to the deleted stream answered {written!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
