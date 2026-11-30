"""sns-publish-wait-for-task-token-resumes-with-the-callback-output."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sns-publish-wait-for-task-token-resumes-with-the-callback-output"
GROUP = "task-callback"
SERVICES = ["sns", "sqs", "stepfunctions"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _gone(fn, *codes: str):
    """A cleanup that runs ``fn`` and treats only ``codes`` as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _halt(sfn, arn: str) -> None:
    """Stop ``arn`` if it still runs, so the machine is deleted with no open execution."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="cleanup")


def _status(sfn, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        assert time.monotonic() < deadline, f"the execution still RUNNING after {budget_s} s"
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An sns:publish.waitForTaskToken Task hands its token to the SQS subscriber and waits; the
    callback's output becomes the Task result, and a callback whose output is not JSON is refused.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-sfntoken-"),
                             Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-sfntoken-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]})})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    role_name = ctx.unique_name("sim2real-xsvc-sfntoken-")
    role = iam.create_role(RoleName=role_name, Tags=_TAG, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic}]}))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="publish"),
                         "NoSuchEntity"))

    definition = json.dumps({"StartAt": "Ask", "States": {"Ask": {
        "Type": "Task", "Resource": "arn:aws:states:::sns:publish.waitForTaskToken",
        "TimeoutSeconds": 240, "ResultPath": "$.reply", "End": True,
        "Parameters": {"TopicArn": topic,
                       "Message": {"token.$": "$$.Task.Token", "order.$": "$.order"}}}}})
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-sfntoken-"), roleArn=role,
                definition=definition,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions refuses a role it cannot assume yet; IAM exposes no readiness signal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone(lambda: sfn.delete_state_machine(stateMachineArn=machine),
                         "StateMachineDoesNotExist"))

    order = ctx.unique_name("order-")
    request = None
    for attempt in range(6):
        execution = sfn.start_execution(stateMachineArn=machine,
                                        input=json.dumps({"order": order}))["executionArn"]
        ctx.on_cleanup(_gone(lambda a=execution: _halt(sfn, a), "ExecutionDoesNotExist"))
        deadline = time.monotonic() + 90
        while request is None and time.monotonic() < deadline:
            msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                       WaitTimeSeconds=5).get("Messages", [])
            if msgs:
                request = msgs[0]
                break
            if sfn.describe_execution(executionArn=execution)["status"] != "RUNNING":
                break
        if request is not None:
            break
        ended = _status(sfn, execution, 30)
        # A new role is assumable, and its policy applies, only after IAM propagates them.
        assert attempt < 5 and ended["status"] == "FAILED", (
            f"no token reached the queue; the execution is {ended['status']!r}")
        time.sleep(min(2 ** (attempt + 1), 15))
    asked = json.loads(request["Body"])
    sqs.delete_message(QueueUrl=url, ReceiptHandle=request["ReceiptHandle"])
    assert sorted(asked) == ["order", "token"] and asked["order"] == order, (
        f"the subscriber must receive the order and a task token; got keys {sorted(asked)!r}, "
        f"order matches={asked.get('order') == order}")
    still = sfn.describe_execution(executionArn=execution)["status"]
    assert still == "RUNNING", f"the Task must wait for its token; the execution is {still!r}"

    bad = _refusal(lambda: sfn.send_task_success(taskToken=asked["token"], output="approved"))
    assert bad == ("InvalidOutput", "Invalid Output: 'approved' is not valid JSON."), (
        f"a callback whose output is not JSON answered {bad!r}")
    waiting = sfn.describe_execution(executionArn=execution)["status"]
    assert waiting == "RUNNING", f"a refused callback must leave the Task waiting; it is {waiting!r}"

    answer = {"approved": order, "by": "subscriber"}
    sfn.send_task_success(taskToken=asked["token"], output=json.dumps(answer))
    done = _status(sfn, execution, 60)
    assert done["status"] == "SUCCEEDED", f"after the callback the execution is {done['status']!r}"
    result = json.loads(done["output"])
    assert result == {"order": order, "reply": answer}, (
        f"the callback output must become $.reply beside the input; output was {result!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
