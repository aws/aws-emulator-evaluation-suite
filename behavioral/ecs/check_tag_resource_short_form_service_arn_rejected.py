"""tag-resource-short-form-service-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-short-form-service-arn-rejected"
GROUP = "tagging"
SERVICES = ["ecs"]

# An AWS-published base image; the service holds zero tasks, so it is never pulled.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459")
_PROBE_KEY = "cost-centre"
_PROBE_VALUE = "ledger-7"
_EXPECTED_MESSAGE = "Long arn format must be used for tagging operations"


def _undo(call, *gone_codes: str):
    """Wrap a delete so that only the resource's own not-found codes count as already done."""

    def _run() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _refused(call) -> tuple:
    """``(code, message)`` the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tag_map(ecs, arn: str) -> dict:
    return {t["key"]: t["value"] for t in ecs.list_tags_for_resource(resourceArn=arn)["tags"]}


def _until(read, ok, what: str, budget_s: float = 120.0):
    """Re-read until ``ok(value)``; raise naming the last value once the budget is spent."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a service named by the short ARN form (no cluster segment) and tags
    nothing, while the same tag on the service's long ARN, as CreateService returns it, lands.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_TagResource.html
    """
    ecs = ctx.client("ecs")
    label = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-ecstsa-")
    ecs.create_cluster(clusterName=cluster, tags=label)
    ctx.on_cleanup(_undo(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-ecstsa-td-")
    td_arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="bridge",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "memory": 64, "essential": True,
                               "command": ["sleep", "60"]}],
        tags=label,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=td_arn))
    assert re.fullmatch(rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:task-definition/"
                        rf"{re.escape(family)}:\d+", td_arn), (
        f"RegisterTaskDefinition returned the revision ARN {td_arn!r}"
    )

    name = ctx.unique_name("sim2real-ecstsa-svc-")
    long_arn = ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=td_arn,
                                  desiredCount=0, launchType="EC2", tags=label)["service"]["serviceArn"]

    def _drop_service() -> None:
        _undo(lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
              "ServiceNotFoundException")()
        _until(lambda: ecs.describe_services(cluster=cluster, services=[name])["services"][0]["status"],
               lambda s: s == "INACTIVE", f"service {name} to become INACTIVE", budget_s=240.0)

    ctx.on_cleanup(_drop_service)

    assert re.fullmatch(rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:service/"
                        rf"{re.escape(cluster)}/{re.escape(name)}", long_arn), (
        f"CreateService returned the service ARN {long_arn!r}, not the long cluster/service form"
    )
    head = long_arn.partition(":service/")[0]
    short_arn = f"{head}:service/{name}"

    got = _refused(lambda: ecs.tag_resource(resourceArn=short_arn,
                                            tags=[{"key": _PROBE_KEY, "value": _PROBE_VALUE}]))
    assert got == ("InvalidParameterException", _EXPECTED_MESSAGE), (
        f"tagging the service by its short ARN was refused with {got!r}"
    )
    after_refusal = _tag_map(ecs, long_arn)
    assert _PROBE_KEY not in after_refusal, (
        f"the refused TagResource still stored a tag on the service: {after_refusal!r}"
    )
    assert after_refusal.get("sim2real") == CHECK, (
        f"the service lost its create-time tag after the refused call: {after_refusal!r}"
    )

    ecs.tag_resource(resourceArn=long_arn, tags=[{"key": _PROBE_KEY, "value": _PROBE_VALUE}])
    tagged = _until(lambda: _tag_map(ecs, long_arn), lambda m: _PROBE_KEY in m,
                    "the tag written through the long ARN to be listed")
    assert tagged[_PROBE_KEY] == _PROBE_VALUE, (
        f"the tag written through the long ARN reads back {tagged[_PROBE_KEY]!r}, not {_PROBE_VALUE!r}"
    )
    listed = _until(lambda: {t["key"]: t["value"] for t in ecs.describe_services(
        cluster=cluster, services=[name], include=["TAGS"])["services"][0].get("tags", [])},
        lambda m: _PROBE_KEY in m, "DescribeServices to show the tag written through the long ARN")
    assert listed.get(_PROBE_KEY) == _PROBE_VALUE, (
        f"DescribeServices with TAGS does not show the tag written through the long ARN: {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
