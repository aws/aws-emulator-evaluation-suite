"""get-resource-log-group-name-in-other-case-not-found."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-log-group-name-in-other-case-not-found"
GROUP = "identifiers"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
TOKEN = re.compile(
    r"RequestToken: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\)$"
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the read to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A LogGroup's primary identifier is its exact, case-sensitive name: GetResource with the
    same name in other letter case is not found, while the exact name reads the group.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-read.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ccCase-")
    other = group.swapcase()

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))

    code, message = _refusal(lambda: cc.get_resource(TypeName=LOG_GROUP, Identifier=other))
    token = TOKEN.search(message)
    assert token, f"the not-found message {message!r} carries no RequestToken in UUID form"
    as_json = json.dumps({"/properties/LogGroupName": other}, separators=(",", ":"))
    expected = (
        f"{LOG_GROUP} Handler returned status FAILED: Resource of type '{LOG_GROUP}' with "
        f"identifier '{as_json}' was not found. "
        f"(HandlerErrorCode: NotFound, RequestToken: {token.group(1)})"
    )
    assert (code, message) == ("ResourceNotFoundException", expected), (
        f"reading the other-case name was answered {(code, message)!r}"
    )

    exact = cc.get_resource(TypeName=LOG_GROUP, Identifier=group)["ResourceDescription"]
    model = json.loads(exact["Properties"])
    assert (exact["Identifier"], model.get("LogGroupName")) == (group, group), (
        f"the exact name reads identifier {exact['Identifier']!r} with model {model!r}"
    )
    assert model.get("Arn", "").endswith(f":log-group:{group}:*"), (
        f"the exact name's model carries Arn {model.get('Arn')!r}"
    )
    native = logs.describe_log_groups(logGroupNamePrefix=other)["logGroups"]
    assert [g["logGroupName"] for g in native] == [], (
        f"DescribeLogGroups lists {[g['logGroupName'] for g in native]!r} under the other-case name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
