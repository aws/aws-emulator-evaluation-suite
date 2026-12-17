"""get-resource-model-follows-retention-changed-through-the-logs-api."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-model-follows-retention-changed-through-the-logs-api"
GROUP = "read-current-state"
SERVICES = ["cloudcontrol"]

GROUP_TYPE = "AWS::Logs::LogGroup"
DONE_STATES = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
STARTING_STATES = {"PENDING", "IN_PROGRESS", "SUCCESS"}
REQUEST_TOKEN = re.compile(r"[-A-Za-z0-9+/=]{1,128}")


def _undo(action, *gone_codes):
    """Run ``action`` as teardown; only the listed not-found codes count as already deleted."""

    def runner():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return runner


def _final_event(cc, token, label):
    """Poll GetResourceRequestStatus for ``token`` until the request ends (at most 180 s)."""
    stop = time.monotonic() + 180
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in DONE_STATES:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still unfinished after 180 s: {event!r}")
        time.sleep(2)


def _model_until(cc, name, accept, label):
    """Poll GetResource until ``accept(model)`` holds (at most 60 s); return the description."""
    stop = time.monotonic() + 60
    while True:
        desc = cc.get_resource(TypeName=GROUP_TYPE, Identifier=name)["ResourceDescription"]
        model = json.loads(desc["Properties"])
        if accept(model):
            return desc, model
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: GetResource still reads {model!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetResource describes a resource's current state: retention set and then removed through
    the CloudWatch Logs API is what the ResourceModel reads, not the value Cloud Control created.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-read.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-cc-livemodel-")

    desired = {"LogGroupName": name, "RetentionInDays": 7,
               "Tags": [{"Key": "sim2real", "Value": CHECK}]}
    started = cc.create_resource(TypeName=GROUP_TYPE,
                                 DesiredState=json.dumps(desired))["ProgressEvent"]
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=name),
                         "ResourceNotFoundException"))
    token = started.get("RequestToken")
    assert isinstance(token, str) and REQUEST_TOKEN.fullmatch(token), (
        f"CreateResource answered a RequestToken of {len(str(token))} characters, expected 1 to "
        f"128 characters of letters, digits, '+', '/', '=' or '-'"
    )
    assert started.get("OperationStatus") in STARTING_STATES, (
        f"CreateResource answered OperationStatus {started.get('OperationStatus')!r}, "
        f"expected a request just accepted: one of {sorted(STARTING_STATES)!r}"
    )
    ended = _final_event(cc, token, "log group create")
    assert ended["OperationStatus"] == "SUCCESS", f"the create request ended {ended!r}"

    desc, model = _model_until(cc, name, lambda m: m.get("RetentionInDays") == 7, "after create")
    assert desc["Identifier"] == name, (
        "GetResource answered an Identifier other than the log group name it was asked for"
    )
    assert model.get("LogGroupName") == name, (
        f"the ResourceModel names log group {model.get('LogGroupName')!r}, not the one created"
    )
    arn = model.get("Arn", "")
    assert arn.startswith(f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{name}"), (
        f"the ResourceModel Arn has {len(arn)} characters and is not this group's ARN"
    )

    logs.put_retention_policy(logGroupName=name, retentionInDays=14)
    _, raised = _model_until(cc, name, lambda m: m.get("RetentionInDays") == 14,
                             "after PutRetentionPolicy 14")
    assert raised.get("LogGroupName") == name, f"the ResourceModel changed name: {raised!r}"

    logs.delete_retention_policy(logGroupName=name)
    _, cleared = _model_until(cc, name, lambda m: "RetentionInDays" not in m,
                              "after DeleteRetentionPolicy")
    groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
    native = [g.get("retentionInDays") for g in groups if g["logGroupName"] == name]
    assert native == [None], f"CloudWatch Logs reads retention {native!r}, expected none set"
    assert cleared.get("LogGroupName") == name, f"the ResourceModel changed name: {cleared!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
