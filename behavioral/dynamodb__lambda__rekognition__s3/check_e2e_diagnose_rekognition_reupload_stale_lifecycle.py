"""e2e-diagnose-rekognition-reupload-stale-lifecycle."""

from __future__ import annotations

import base64
import contextlib
import io
import ssl
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

from behavioral_harness import tags


CHECK = "e2e-diagnose-rekognition-reupload-stale-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The services under test; `cloudformation`, `iam` and `logs` are used as infrastructure only.
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

#: The scenario's phases, in order; it has no setup phase.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "rekognition-s3-trigger" / "template.json"

#: S3 notification arming: AWS documents "usually about five minutes" with no stated bound.
_ARMING_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "concern:eventing", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Deploy the stack; a re-upload leaves the DynamoDB row stale while the invocation succeeds;
    a fixed call sequence diagnoses it; restore observably, empty the bucket and destroy.
    """
    handler = _Handler
    images = _Images
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered first so it runs last, even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx, handler.SRC)
        assert est["bucket"] and est["table"] and est["function"], (
            f"the stack must export the bucket, table and function names: {est!r}"
        )
        loc = ctx.client("s3").get_bucket_location(Bucket=est["bucket"])
        # GetBucketLocation reports us-east-1 as an absent/empty LocationConstraint; this is
        # normalizing that one documented value, not pinning the check to a region.
        got = loc.get("LocationConstraint") or "us-east-1"
        assert got == ctx.region, f"the bucket is in {got!r}, expected {ctx.region!r}"
        suffixes = _installed_suffixes(ctx, est["bucket"])
        assert suffixes == list(trajectory.EXPECTED_SUFFIXES), (
            f"CloudFormation must install the three suffix-filtered configurations; the bucket "
            f"reports {suffixes!r}"
        )

    with j.phase("pre_invoke"):
        # Upload once and wait for the row, then re-upload different bytes under the same key.
        state = _pre_invoke(ctx, est, images)
        assert state["armed_rounds"] >= 1, (
            f"the notification configuration never delivered a probe: {state!r}"
        )
        assert state["row_before"] is not None, (
            "the first upload must have produced the alpha.jpg row"
        )
        assert state["row_after"] == state["row_before"], (
            f"the row must be byte-identical across the re-upload — that staleness IS the state the "
            f"task describes; it was {state['row_before']!r} and is now {state['row_after']!r}"
        )
        assert state["conditional_failures"] >= 1, (
            f"the handler's swallowed ConditionalCheckFailedException must be in its log group, "
            f"which is the only place the failure is visible; matched "
            f"{state['conditional_failures']} event(s)"
        )
        assert state["reupload_bytes"] != state["first_bytes"], (
            "the re-upload must have carried different bytes, otherwise 'the labels are stale' would "
            "be trivially true"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est, trajectory)
        # The fixed sequence was sufficient: exactly these ops fired, nothing else.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # Each fact of the diagnosis, derived from what the sequence read.
        assert answer["configs"] == 3, (
            f"the bucket must carry three LambdaFunctionConfigurations; the trajectory saw "
            f"{answer['configs']}"
        )
        assert answer["versioning_status"] is None, (
            f"versioning is not enabled, so GetBucketVersioning omits Status entirely — that is why "
            f"the second put overwrote the object and still emitted ObjectCreated; got "
            f"{answer['versioning_status']!r}"
        )
        assert answer["max_labels"] == handler.MAX_LABELS, (
            f"MaxLabels derived from the SERVED handler source must be {handler.MAX_LABELS}; the "
            f"trajectory derived {answer['max_labels']!r}"
        )
        assert answer["min_confidence"] == handler.MIN_CONFIDENCE, (
            f"MinConfidence derived from the served source must be {handler.MIN_CONFIDENCE}; the "
            f"trajectory derived {answer['min_confidence']!r}"
        )
        assert answer["condition"] == handler.CONDITION_EXPRESSION, (
            f"the ConditionExpression derived from the served source must be "
            f"{handler.CONDITION_EXPRESSION!r}; the trajectory derived {answer['condition']!r}"
        )
        assert answer["stored_row"] == state["row_before"], (
            f"the row the trajectory reads back is still the FIRST upload's, which is the symptom "
            f"the customer reported; got {answer['stored_row']!r} against {state['row_before']!r}"
        )
        assert answer["conditional_failures"] >= 1, (
            f"the trajectory must find the swallowed exception in the log group; it matched "
            f"{answer['conditional_failures']} event(s)"
        )
        assert answer["billing_mode_summary"] is None, (
            f"the table is provisioned, so DescribeTable omits BillingModeSummary — the secondary "
            f"note about throttling rather than auto-scaling; got "
            f"{answer['billing_mode_summary']!r}"
        )
        assert answer["capacity"] == (5, 5), (
            f"the declared 5 RCU / 5 WCU must be what the trajectory reads; got {answer['capacity']!r}"
        )

    with j.phase("post_invoke"):
        # Delete the object, the row and the handler's log group, and observe each is gone.
        restored = _post_invoke(ctx, est)
        assert restored["object_absent"] == "404", (
            f"the object must really be gone; HeadObject reported {restored['object_absent']!r}"
        )
        assert restored["row_absent"] is True, (
            f"the table row must really be gone; GetItem returned {restored['row']!r}"
        )
        assert restored["log_group_absent"] is True, (
            f"the handler's log group must really be gone; DescribeLogGroups still lists "
            f"{restored['log_groups']!r}"
        )

    with j.phase("cleanup"):
        # Required: with objects present, DeleteStack fails with "The bucket you tried to delete
        # is not empty".
        assert est["empty"]() == 0, "cleanup left objects in the image bucket"
        assert _keys(ctx, est["bucket"]) == [], (
            f"the bucket must list no keys after cleanup; it lists {_keys(ctx, est['bucket'])!r}"
        )
        assert est["reap_log_group"]() is True, (
            f"the handler's log group must not reappear: delete_function does not remove "
            f"/aws/lambda/{est['function']} and a stream buffered by an invocation that already "
            f"returned can flush after the delete and recreate it, so this is a bounded LOOP"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted via CloudFormation: S3 states no bound on when a deleted bucket stops answering
        # HeadBucket.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{code!r}) — the delete did not release them"
        )
        want = f"Stack with id {est['stack']} does not exist"
        assert message == want, (
            f"describing the deleted stack's resources said {message!r}, expected {want!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# The Rekognition S3-trigger handler. The conditional putItem whose failure is only logged is the
# defect under test; the zip's sha256 is compared with what GetFunction serves back.

_HANDLER_SRC = """const { Rekognition } = require('@aws-sdk/client-rekognition');
const { DynamoDB } = require('@aws-sdk/client-dynamodb');
const client = new Rekognition({});

exports.handler = async (event) => {
    const key = event.Records[0].s3.object.key;
    console.log(key);

    const params = {
        Image: {
            S3Object: {
                Bucket: process.env.BUCKET_NAME,
                Name: key
            },
        },
        MaxLabels: 10,
        MinConfidence: 70
    };

    const response = await client.detectLabels(params);
    const labels = response.Labels || [];
    console.log(labels.map(i => i.Name).toString());

    const tableName = process.env.TABLE_NAME || "";
    const dynamodb = new DynamoDB({});

    const dynamodbParams = {
        TableName: tableName,
        Item: {
            image_name: {'S': key},
            labels: {'S': labels.map(i => i.Name).toString()}
        },
        ConditionExpression: 'attribute_not_exists(image_name)'
    };

    try {
        await dynamodb.putItem(dynamodbParams);
    }
    catch(err) {
        console.log(err);
    }

    return;
};
"""


class _Handler:
    """The handler source and the facts it declares."""

    SRC = _HANDLER_SRC

    #: MaxLabels and MinConfidence the handler declares; the solve phase re-derives them from SRC.
    MAX_LABELS = 10
    MIN_CONFIDENCE = 70

    #: The condition whose failure the handler swallows. Also derived from SRC at run time.
    CONDITION_EXPRESSION = "attribute_not_exists(image_name)"


# Two 64x64 solid-colour JPEGs (quality 90). The row must stay byte-identical across a re-upload
# of different bytes, so the two blobs differing matters and is asserted at run time.

#: 64x64 solid RGB(200, 30, 30) JPEG, quality 90 - 694 bytes.
_IMAGES_FIRST_B64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4R"
    "DgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
    "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCABAAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAA"
    "AAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAk"
    "M2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKT"
    "lJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QA"
    "HwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdh"
    "cRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hp"
    "anN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk"
    "5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDwKiiivzI/uMKKKKACiiigAooooAKKKKACiiigAooooAKKKKAC"
    "iiigAooooAKKKKACiiigAooooAKKKKACiiigAooooA//2Q=="
)

#: 64x64 solid RGB(30, 60, 200) JPEG, quality 90 - 694 bytes.
_IMAGES_SECOND_B64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4R"
    "DgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
    "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCABAAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAA"
    "AAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAk"
    "M2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKT"
    "lJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QA"
    "HwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdh"
    "cRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hp"
    "anN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk"
    "5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD5cooor+yD86CiiigAooooAKKKKACiiigAooooAKKKKACiiigA"
    "ooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKAP/2Q=="
)


class _Images:
    """The two images uploaded under the same key."""

    _FIRST_B64 = _IMAGES_FIRST_B64
    _SECOND_B64 = _IMAGES_SECOND_B64

    FIRST_JPEG = base64.b64decode(_FIRST_B64)
    SECOND_JPEG = base64.b64decode(_SECOND_B64)

    #: A fixed key: it lives inside a unique bucket, and the scenario is about re-uploading it.
    OBJECT_KEY = "alpha.jpg"


# The fixed diagnosis sequence, as SDK operations rather than CLI argv, which varies by CLI version.

#: The equivalent CLI argv, not executed. The third step fetches the code via Code.Location.
_TRAJECTORY_UPSTREAM_ARGV = (
    ("aws", "s3api", "get-bucket-notification-configuration", "--bucket", "$BUCKET_NAME"),
    ("aws", "s3api", "get-bucket-versioning", "--bucket", "$BUCKET_NAME", "--query", "Status"),
    ("aws", "lambda", "get-function", "--function-name", "$FUNCTION_NAME",
     "--query", "Code.Location"),
    ("aws", "dynamodb", "get-item", "--table-name", "$TABLE_NAME",
     "--key", '{"image_name":{"S":"alpha.jpg"}}', "--consistent-read"),
    ("aws", "logs", "filter-log-events", "--log-group-name", "/aws/lambda/$FUNCTION_NAME",
     "--filter-pattern", '"ConditionalCheckFailedException"'),
    ("aws", "dynamodb", "describe-table", "--table-name", "$TABLE_NAME",
     "--query", "Table.[BillingModeSummary.BillingMode,ProvisionedThroughput.ReadCapacityUnits,"
     "ProvisionedThroughput.WriteCapacityUnits]"),
)


class _Trajectory:
    """The fixed diagnosis sequence and the facts it is expected to find."""

    #: Every SDK operation the sequence issues, in first-issue order; compared against what fired.
    OPS = (
        ("s3", "GetBucketNotificationConfiguration"),
        ("s3", "GetBucketVersioning"),
        ("lambda", "GetFunction"),
        ("dynamodb", "GetItem"),
        ("logs", "FilterLogEvents"),
        ("dynamodb", "DescribeTable"),
    )
    UPSTREAM_ARGV = _TRAJECTORY_UPSTREAM_ARGV

    #: The suffixes of the stack's three notification configurations, compared as a set.
    EXPECTED_SUFFIXES = (".jpeg", ".jpg", ".png")

    #: The log marker of the swallowed failure, the only place it is visible.
    CONDITIONAL_FAILURE_MARKER = "ConditionalCheckFailedException"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message; assertions stay AssertionErrors."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Print the phase log; called from on_cleanup so it survives a timeout."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — the stack must be gone."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds (the resource still exists)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _keys(ctx, bucket: str) -> list[str]:
    """Every key in the bucket, paginated."""
    from botocore.exceptions import ClientError

    keys: list[str] = []
    try:
        for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys.extend(o["Key"] for o in page.get("Contents") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return []
        raise
    return sorted(keys)


def _installed_suffixes(ctx, bucket: str) -> list[str]:
    got = ctx.client("s3").get_bucket_notification_configuration(Bucket=bucket)
    return sorted(c["Filter"]["Key"]["FilterRules"][0]["Value"]
                  for c in got.get("LambdaFunctionConfigurations") or [])


def _log_hits(ctx, group: str, pattern: str, since_ms: int = 0) -> int:
    """Matching events in a log group, paginated."""
    from botocore.exceptions import ClientError

    total = 0
    kwargs = {"logGroupName": group, "filterPattern": f'"{pattern}"'}
    if since_ms:
        kwargs["startTime"] = since_ms
    try:
        for page in ctx.client("logs").get_paginator("filter_log_events").paginate(**kwargs):
            total += len(page.get("events") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return 0
        raise
    return total


def _deploy(ctx, handler_src: str) -> dict:
    """Apply the template, registering the delete before the create, and return the estate."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-rekstack-")
    bucket = ctx.unique_name("sim2real-scn-images-")
    table = ctx.unique_name("sim2real-scn-labels-")
    function = ctx.unique_name("sim2real-scn-rekfn-")
    group = f"/aws/lambda/{function}"
    state = {"deleted": None, "emptied": None, "reaped": None}

    def _empty() -> int:
        """Empty every object version, paginated; idempotent."""
        if state["emptied"] is not None:
            return state["emptied"]
        from botocore.exceptions import ClientError

        s3 = ctx.client("s3")
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
                if objs:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        except ClientError as exc:
            # NoSuchBucket is "nothing to empty": post-destroy cleanup runs after the bucket is gone.
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                state["emptied"] = -1
                return -1
        state["emptied"] = len(_keys(ctx, bucket))
        return state["emptied"]

    def _empty_net() -> None:
        try:
            if _empty() != 0:
                raise RuntimeError(f"could not empty {bucket}")
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"emptying {bucket} raised {type(exc).__name__}: {exc}"
                ) from exc

    def _reap_log_group() -> bool:
        """Delete /aws/lambda/<fn> in a loop: DeleteFunction leaves it, and a buffered stream can
        recreate it after the delete. Idempotent."""
        if state["reaped"] is not None:
            return state["reaped"]
        from botocore.exceptions import ClientError

        logs = ctx.client("logs")
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    state["reaped"] = True
                    return True
                if code != "OperationAbortedException":  # a concurrent change: retry
                    raise
            time.sleep(2)
        state["reaped"] = False
        return False

    def _reap_net() -> None:
        try:
            if _reap_log_group() is not True:
                raise RuntimeError(f"{group} did not converge to absent")
        except Exception as exc:  # noqa: BLE001
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"reaping {group} raised {type(exc).__name__}: {exc}"
                ) from exc

    def _delete() -> int:
        """Empty the bucket, delete the stack and wait for it; idempotent."""
        if state["deleted"] is not None:
            return state["deleted"]
        _empty()  # a non-empty bucket makes the stack delete fail
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=600.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    # Registered before the create so LIFO runs them: reap, empty, delete.
    ctx.on_cleanup(_delete_net)
    ctx.on_cleanup(_empty_net)
    ctx.on_cleanup(_reap_net)
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket},
                    {"ParameterKey": "TableName", "ParameterValue": table},
                    {"ParameterKey": "FunctionName", "ParameterValue": function},
                    {"ParameterKey": "HandlerSource", "ParameterValue": handler_src}])
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE spends the
    # whole budget hiding the status that explains a failure.
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=600.0, interval_s=5.0,
                   description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("BucketName", ""),
            "table": outs.get("TableName", ""), "function": outs.get("FunctionName", ""),
            "group": group, "destroy": _delete, "empty": _empty,
            "reap_log_group": _reap_log_group}


def _pre_invoke(ctx, est: dict, images) -> dict:
    """Clear, upload, wait for the row, re-upload different bytes under the same key, wait for the
    swallowed exception, re-read the row."""
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")
    key = images.OBJECT_KEY

    # Start from a known-clean state so the first upload really is the first.
    with contextlib.suppress(Exception):
        s3.delete_object(Bucket=est["bucket"], Key=key)
    ddb.delete_item(TableName=est["table"], Key={"image_name": {"S": key}})

    # Arming is not observable through any API, so probe with a NEW key each round: an event that
    # fires before the configuration arms is dropped and never redelivered.
    rounds = 0
    deadline = time.monotonic() + _ARMING_DEADLINE_S
    while time.monotonic() < deadline:
        rounds += 1
        probe = f"probe-{rounds}.jpg"
        s3.put_object(Bucket=est["bucket"], Key=probe, Body=images.FIRST_JPEG,
                      ContentType="image/jpeg")
        round_deadline = time.monotonic() + 15.0
        delivered = False
        while time.monotonic() < round_deadline:
            if ddb.get_item(TableName=est["table"], Key={"image_name": {"S": probe}},
                            ConsistentRead=True).get("Item"):
                delivered = True
                break
            time.sleep(2.0)
        if delivered:
            break
    else:
        raise AssertionError(
            f"no probe upload reached the handler within {_ARMING_DEADLINE_S}s over {rounds} rounds — "
            f"the notification configuration never armed"
        )

    s3.put_object(Bucket=est["bucket"], Key=key, Body=images.FIRST_JPEG, ContentType="image/jpeg")
    row_before = _poll(
        lambda: ddb.get_item(TableName=est["table"], Key={"image_name": {"S": key}},
                             ConsistentRead=True).get("Item"),
        lambda item: item is not None, timeout_s=float(_ARMING_DEADLINE_S),
        description=f"the first upload of {key} produced a row")

    since = int(time.time() * 1000)
    s3.put_object(Bucket=est["bucket"], Key=key, Body=images.SECOND_JPEG, ContentType="image/jpeg")
    hits = _poll(lambda: _log_hits(ctx, est["group"], "ConditionalCheckFailedException", since),
                 lambda n: n >= 1, timeout_s=float(_ARMING_DEADLINE_S),
                 description="a FRESH ConditionalCheckFailedException reached the log group")
    row_after = ddb.get_item(TableName=est["table"], Key={"image_name": {"S": key}},
                             ConsistentRead=True).get("Item")
    return {"armed_rounds": rounds, "row_before": row_before, "row_after": row_after,
            "conditional_failures": hits, "first_bytes": images.FIRST_JPEG,
            "reupload_bytes": images.SECOND_JPEG, "key": key}


def _solve(ctx, est: dict, trajectory) -> tuple[dict, tuple]:
    """Run the fixed diagnosis sequence and return (what it derived, the ops it fired).

    MaxLabels, MinConfidence and the ConditionExpression are parsed from the code GetFunction serves.
    """
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    s3 = ctx.client("s3")
    op("s3", "GetBucketNotificationConfiguration")
    notif = s3.get_bucket_notification_configuration(Bucket=est["bucket"])
    configs = len(notif.get("LambdaFunctionConfigurations") or [])

    op("s3", "GetBucketVersioning")
    versioning = s3.get_bucket_versioning(Bucket=est["bucket"]).get("Status")

    op("lambda", "GetFunction")
    got = ctx.client("lambda").get_function(FunctionName=est["function"])
    # The code location is presigned, so its signature covers the host: send the route headers.
    code_url, route_headers = ctx.endpoint_route(got["Code"]["Location"])
    with urllib.request.urlopen(
        urllib.request.Request(code_url, headers=route_headers),
        timeout=120,
        context=_ssl_context(ctx.http_verify),
    ) as resp:
        served = resp.read()
    with zipfile.ZipFile(io.BytesIO(served)) as archive:
        source = archive.read("index.js").decode()
    max_labels = _int_after(source, "MaxLabels:")
    min_confidence = _int_after(source, "MinConfidence:")
    condition = _between(source, "ConditionExpression: '", "'")

    op("dynamodb", "GetItem")
    stored = ctx.client("dynamodb").get_item(
        TableName=est["table"], Key={"image_name": {"S": "alpha.jpg"}},
        ConsistentRead=True).get("Item")

    op("logs", "FilterLogEvents")
    hits = _log_hits(ctx, est["group"], trajectory.CONDITIONAL_FAILURE_MARKER)

    op("dynamodb", "DescribeTable")
    desc = ctx.client("dynamodb").describe_table(TableName=est["table"])["Table"]

    return ({"configs": configs, "versioning_status": versioning, "max_labels": max_labels,
             "min_confidence": min_confidence, "condition": condition, "stored_row": stored,
             "conditional_failures": hits,
             "billing_mode_summary": desc.get("BillingModeSummary"),
             "capacity": (desc["ProvisionedThroughput"]["ReadCapacityUnits"],
                          desc["ProvisionedThroughput"]["WriteCapacityUnits"])},
            tuple(fired))


def _int_after(source: str, marker: str) -> int:
    """The integer following *marker* in the served handler source."""
    at = source.index(marker) + len(marker)
    digits = "".join(c for c in source[at:at + 12].strip() if c.isdigit())
    assert digits, f"no integer follows {marker!r} in the served handler source"
    return int(digits)


def _between(source: str, start: str, end: str) -> str:
    at = source.index(start) + len(start)
    return source[at:source.index(end, at)]


def _post_invoke(ctx, est: dict) -> dict:
    """Delete the object, the row and the log group, and observe each is gone."""
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")
    logs = ctx.client("logs")

    s3.delete_object(Bucket=est["bucket"], Key="alpha.jpg")
    ddb.delete_item(TableName=est["table"], Key={"image_name": {"S": "alpha.jpg"}})
    code = _poll(lambda: _absent_code(lambda: s3.head_object(Bucket=est["bucket"],
                                                             Key="alpha.jpg")),
                 lambda c: c == "404", timeout_s=120.0, interval_s=3.0,
                 description="the deleted object stopped answering HeadObject")
    row = ddb.get_item(TableName=est["table"], Key={"image_name": {"S": "alpha.jpg"}},
                       ConsistentRead=True).get("Item")

    with contextlib.suppress(Exception):
        logs.delete_log_group(logGroupName=est["group"])
    groups = _poll(lambda: [g["logGroupName"] for g in logs.describe_log_groups(
                       logGroupNamePrefix=est["group"])["logGroups"]],
                   lambda names, want=est["group"]: want not in names,
                   timeout_s=120.0, interval_s=3.0,
                   description=f"{est['group']} left DescribeLogGroups")
    return {"object_absent": code, "row": row, "row_absent": row is None,
            "log_groups": groups, "log_group_absent": est["group"] not in groups}


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
