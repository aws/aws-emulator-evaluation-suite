"""https-endpoint-base-url-with-query-userinfo-or-fragment-is-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "https-endpoint-base-url-with-query-userinfo-or-fragment-is-rejected"
GROUP = "experiments"
SERVICES = ["cloudwatchomni"]

_REFUSAL = ("TARGET_DEFINITION_INVALID: target.definition.httpsEndpoint.baseUrl must be an "
            "https:// URL with a host and no userinfo, query or fragment")
_REFUSED_URLS = {
    "plain-http": "http://example.com/orders",
    "query": "https://example.com/orders?stage=beta",
    "userinfo": "https://reviewer@example.com/orders",
    "fragment": "https://example.com/orders#latest",
}
_ACCEPTED_URL = "https://example.com/orders"


def _undo(delete, *gone_codes: str):
    """A cleanup for ``delete`` that tolerates only the codes meaning the resource is gone."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that goes through raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _execution_role(ctx, iam, results_group: str) -> str:
    """A role the CloudWatch service assumes, allowed to check and write the results log group."""
    name = ctx.unique_name("sim2real-behav-cwo-urlrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{results_group}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [group_arn, f"{group_arn}:log-stream:*"]},
        {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="write-results", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-results"),
                         "NoSuchEntity"))
    return arn


def _while_role_settles(call):
    """Run ``call``, retrying only the refusals a just-created role or policy gives until IAM settles."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            settling = (
                (err["Code"] == "ValidationException"
                 and err.get("Message", "").startswith("EXECUTION_ROLE_NOT_ASSUMABLE:"))
                or (err["Code"] == "AccessDeniedException"
                    and "was denied logs:DescribeLogGroups" in err.get("Message", ""))
            )
            if not settling or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _ids_for_service(ctx, omni, service: str) -> list[str]:
    ids, token = [], None
    while True:
        kwargs = {"targetServiceName": service}
        if token:
            kwargs["nextToken"] = token
        page = omni.list_experiments(**kwargs)
        ids.extend(e["experimentId"] for e in page["items"])
        token = page.get("nextToken")
        left = ctx.time_left()
        if not token or (left is not None and left < 30):
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An HTTPS endpoint target's base URL must be https with no userinfo, query or fragment: each
    such URL is refused and creates nothing, while the same URL without the extra part is accepted.
    """
    omni = ctx.client("cloudwatchomni")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    # The execution role may write results only under this prefix.
    results = "/aws/cloudwatch/experiments/" + ctx.unique_name("sim2real-behav-cwo-url-")
    logs.create_log_group(logGroupName=results, logGroupClass="STANDARD", tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=results),
                         "ResourceNotFoundException"))
    role_arn = _execution_role(ctx, iam, results)

    def create(url: str, service: str):
        return omni.create_experiment(
            name=ctx.unique_name("sim2real-behav-cwo-url-"), clientToken=str(uuid.uuid4()),
            target={"name": "orders api", "serviceName": service, "environment": "beta",
                    "definition": {"httpsEndpoint": {"baseUrl": url}}},
            experimentType="DATASET",
            experimentConfig={"dataset": {"executionRoleArn": role_arn, "resultsLogGroup": results}},
            tags={"sim2real": CHECK},
        )["experiment"]

    control_service = ctx.unique_name("sim2real-orders-ok-")
    control = _while_role_settles(lambda: create(_ACCEPTED_URL, control_service))
    ctx.on_cleanup(_undo(lambda e=control["experimentId"]: omni.delete_experiment(experimentId=e),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"exp-[0-9A-Z]{26}", control["experimentId"]), (
        f"CreateExperiment returned a malformed experimentId: {control['experimentId']!r}"
    )
    read = omni.get_experiment(experimentId=control["experimentId"])["experiment"]
    assert read["target"]["definition"] == {"httpsEndpoint": {"baseUrl": _ACCEPTED_URL}}, (
        f"the accepted base URL reads back as {read['target']['definition']!r}"
    )

    refused_services = {}
    for label, url in _REFUSED_URLS.items():
        service = ctx.unique_name(f"sim2real-orders-{label}-")
        refused_services[label] = service

        def attempt(u=url, s=service):
            made = create(u, s)
            # Delete what a target that wrongly accepts the URL creates.
            ctx.on_cleanup(_undo(lambda e=made["experimentId"]: omni.delete_experiment(
                experimentId=e), "ResourceNotFoundException"))
            return made

        got = _refusal(attempt)
        assert got == ("ValidationException", _REFUSAL), (
            f"a {label} base URL was answered {got!r}"
        )

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while control["experimentId"] not in _ids_for_service(ctx, omni, control_service):
        if time.monotonic() > deadline:
            raise AssertionError("ListExperiments never listed the accepted experiment by its service")
        time.sleep(2)
    for label, service in refused_services.items():
        stray = _ids_for_service(ctx, omni, service)
        assert stray == [], f"the refused {label} request left {len(stray)} experiment(s) listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
