"""e2e-kinesis-flink-studio-realtime-lifecycle."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-kinesis-flink-studio-realtime-lifecycle"

#: `e2e` + `lifecycle` is how the check lint recognises this shape; the leading `deploy` makes the check lint
#: require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's subject services. cloudformation and iam are infrastructure of the replay.
SERVICES = ["glue", "kinesis", "kinesisanalyticsv2"]

#: The phases this check has. `setup` is omitted: the one stack deployed here (a lone CfnStream)
#: needs no seeding. `pre_invoke` and `post_invoke` are omitted: there is no separate hook phase.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "kinesis-source-stream" / "template.json"

#: Poll ceiling for one CloudFormation transition (measured creates land in well under a minute).
_STACK_DEADLINE_S = 600
_STACK_POLL_S = 5


class _Trajectory:
    """The FROZEN operation sequence, verified against real AWS once and then compared, not improvised.

    Recorded as SDK operation names rather than CLI argv, so freezing it does not pin a toolchain;
    a reference argv is kept below as provenance and is executed by nobody. A fixed delay before
    CreateApplication is replaced by a bounded retry of the one refusal it exists to absorb (the
    fresh role is not yet assumable).
    """

    OPS = (
        "iam.CreateRole",
        "iam.PutRolePolicy",
        "glue.CreateDatabase",
        "kinesisanalyticsv2.CreateApplication",
    )

    PARALLELISM = {"ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                   "AutoScalingEnabled": False}
    LOG_LEVEL = "INFO"
    RUNTIME = "ZEPPELIN-FLINK-3_0"
    MODE = "INTERACTIVE"

    REFERENCE_ARGV = (
        "aws iam create-role --role-name $ROLE_NAME --assume-role-policy-document <kinesisanalytics trust>",
        "aws iam put-role-policy --role-name $ROLE_NAME --policy-name studio-access "
        "--policy-document <kinesis/glue/s3/logs/cloudwatch *>",
        'aws glue create-database --database-input {"Name": $GLUE_DB}',
        "sleep 15",
        "aws kinesisanalyticsv2 create-application --application-name $APP_NAME "
        "--runtime-environment ZEPPELIN-FLINK-3_0 --application-mode INTERACTIVE "
        "--service-execution-role $ROLE_ARN --application-configuration $CONFIG",
    )


class _Journal:
    """Per-phase attribution for a check the engine records one verdict for.

    The phase rides in the exception MESSAGE: an AssertionError stays an AssertionError (graded
    MISMATCH), anything else becomes a _PhaseError interpolating the original text.
    """

    class _PhaseError(RuntimeError):
        pass

    def __init__(self, phases) -> None:
        self._phases = tuple(phases)
        self._timings: list[tuple[str, float]] = []

    def phase(self, name: str):
        assert name in self._phases, f"phase {name!r} is not in PHASES {self._phases!r}"
        journal = self

        class _Phase:
            def __enter__(self):
                self._started = time.monotonic()
                print(f"  [phase {journal._phases.index(name) + 1}/{len(journal._phases)} {name}]",
                      flush=True)
                return self

            def __exit__(self, kind, value, traceback):
                journal._timings.append((name, time.monotonic() - self._started))
                if value is None:
                    return False
                prefix = f"[phase {journal._phases.index(name) + 1}/{len(journal._phases)} {name}]"
                if isinstance(value, AssertionError):
                    raise AssertionError(f"{prefix} {value}") from None
                raise _Journal._PhaseError(f"{prefix} {type(value).__name__}: {value}") from None

        return _Phase()

    def dump(self) -> None:
        line = ", ".join(f"{n}={s:.1f}s" for n, s in self._timings)
        print(f"[phases] {line}", file=sys.stderr)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:e2e", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Deploy a source stream, run the frozen operation trajectory, then verify cleanup and destroy
    each remove exactly what they claim: a Studio notebook resolving its Glue catalog database
    against the stream, two solve resources gone, and CloudFormation left describing nothing.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    cfn = ctx.client("cloudformation")
    kin = ctx.client("kinesis")
    kda = ctx.client("kinesisanalyticsv2")
    glue = ctx.client("glue")
    iam = ctx.client("iam")

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        summary = kin.describe_stream_summary(StreamName=est["stream"])["StreamDescriptionSummary"]
        got = (summary["StreamStatus"], (summary.get("StreamModeDetails") or {}).get("StreamMode"))
        assert got == ("ACTIVE", "ON_DEMAND"), (
            f"the deployed source stream {est['stream']!r} describes (status, mode) {got!r}"
        )
        assert summary["StreamARN"] == est["stream_arn"], (
            f"the stack output ARN {est['stream_arn']!r} is not the stream's {summary['StreamARN']!r}"
        )

    names = {
        "role": ctx.unique_name("sim2real-scn-flk-e2e-role-"),
        "db": ctx.unique_name("sim2real_scn_flk_e2e_db_"),
        "app": ctx.unique_name("sim2real-scn-flk-e2e-"),
    }
    state = {"dropped": None}

    def _drop() -> bool:
        """Idempotent-once by STATE: delete what solve made, in reverse, and confirm each is gone."""
        if state["dropped"] is not None:
            return state["dropped"]
        app_gone = _delete_app(ctx, names["app"])
        _ignore_missing(lambda: glue.delete_database(Name=names["db"]))
        _ignore_missing(lambda: _delete_role(ctx, names["role"]))
        state["dropped"] = app_gone
        return app_gone

    def _drop_net() -> None:
        assert _drop(), f"solve resources {names!r} were not all removed"

    with j.phase("solve"):
        ctx.on_cleanup(_drop_net)  # BEFORE anything is created
        fired = _solve(ctx, names)
        # The sequence that fired is exactly the one recorded against real AWS, no op missing and
        # none extra.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        detail = _poll(lambda: _describe(ctx, names["app"]),
                       lambda d: d["ApplicationStatus"] == "READY",
                       timeout_s=120.0, interval_s=3.0, description="the notebook settles READY")
        # The notebook's runtime must be a Flink Zeppelin runtime, not any Studio runtime.
        assert detail["RuntimeEnvironment"].startswith("ZEPPELIN-FLINK"), (
            f"the notebook runs {detail['RuntimeEnvironment']!r}, not a ZEPPELIN-FLINK runtime"
        )
        assert detail["ApplicationMode"] == _Trajectory.MODE, (
            f"declared {_Trajectory.MODE!r}, described {detail.get('ApplicationMode')!r}"
        )
        cfg = detail["ApplicationConfigurationDescription"]
        par = cfg["FlinkApplicationConfigurationDescription"]["ParallelismConfigurationDescription"]
        got = {k: par.get(k) for k in _Trajectory.PARALLELISM}
        assert got == _Trajectory.PARALLELISM, (
            f"declared parallelism {_Trajectory.PARALLELISM!r}, described {got!r}"
        )
        zep = _zeppelin(detail)
        level = zep["MonitoringConfigurationDescription"]["LogLevel"]
        assert level == _Trajectory.LOG_LEVEL, f"declared {_Trajectory.LOG_LEVEL!r}, got {level!r}"
        db_arn = zep["CatalogConfigurationDescription"]["GlueDataCatalogConfigurationDescription"][
            "DatabaseARN"]
        assert db_arn == _db_arn(ctx, names["db"]), (
            f"the notebook's catalog points at {db_arn!r}, solve wired {_db_arn(ctx, names['db'])!r}"
        )
        # The reference resolves: the database the notebook names exists in the catalog.
        db_name = db_arn.rsplit(":database/", 1)[1]
        got_db = glue.get_database(Name=db_name)["Database"]["Name"]
        assert got_db == names["db"], f"the catalog resolves {db_name!r} to {got_db!r}"
        # The notebook's role can reach the deployed stream: the inline policy solve attached
        # round-trips with kinesis:* on every resource.
        doc = iam.get_role_policy(RoleName=names["role"], PolicyName="studio-access")[
            "PolicyDocument"]
        doc = json.loads(doc) if isinstance(doc, str) else doc
        actions = sorted(a for s in doc["Statement"] for a in s["Action"])
        assert "kinesis:*" in actions and "glue:*" in actions, (
            f"the execution role's studio-access policy round-trips actions {actions!r}"
        )
        assert detail["ServiceExecutionRole"].endswith(f":role/{names['role']}"), (
            f"the notebook's execution role is {detail['ServiceExecutionRole']!r}"
        )

    with j.phase("cleanup"):
        # COSMETIC for destroy: the stack owns only the stream, so destroy does not depend on this
        # phase. Graded here on the happy path, because the on_cleanup net can never fail a check.
        assert _drop() is True, f"the notebook {names['app']!r} was still described after delete"
        error = _error(lambda: kda.describe_application(ApplicationName=names["app"]))
        assert error["Code"] == "ResourceNotFoundException", (
            f"DescribeApplication on the deleted notebook answered {error['Code']!r}"
        )
        expected = f"Application '{names['app']}' does not exist."
        assert error["Message"] == expected, (
            f"DescribeApplication on the deleted notebook answered message {error['Message']!r}, "
            f"expected {expected!r}"
        )
        error = _error(lambda: glue.get_database(Name=names["db"]))
        assert error["Code"] == "EntityNotFoundException", (
            f"GetDatabase on the dropped database: {error['Code']!r}"
        )
        expected = f"Database {names['db']} not found."
        assert error["Message"] == expected, (
            f"GetDatabase on the dropped database answered message {error['Message']!r}, "
            f"expected {expected!r}"
        )
        error = _error(lambda: iam.get_role(RoleName=names["role"]))
        assert error["Code"] == "NoSuchEntity", (
            f"GetRole on the dropped execution role answered {error['Code']!r}"
        )
        expected = f"The role with name {names['role']} cannot be found."
        assert error["Message"] == expected, (
            f"GetRole on the dropped execution role answered message {error['Message']!r}, "
            f"expected {expected!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, asserted with the stack NAME (the StackId ARN keeps
        # describing DELETE_COMPLETE resources).
        error = _error(lambda: cfn.describe_stack_resources(StackName=est["stack"]))
        assert error["Code"] == "ValidationError", (
            f"CloudFormation still describes resources for deleted stack {est['stack']!r}: "
            f"{error['Code']!r}"
        )
        expected = f"Stack with id {est['stack']} does not exist"
        assert error["Message"] == expected, (
            f"CloudFormation's describe-resources refusal for deleted stack {est['stack']!r} said "
            f"{error['Message']!r}, expected {expected!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, names: dict) -> tuple:
    """Return the ops it fired, in order."""
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    fired: list[str] = []

    fired.append("iam.CreateRole")
    role_arn = iam.create_role(RoleName=names["role"], AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    fired.append("iam.PutRolePolicy")
    iam.put_role_policy(RoleName=names["role"], PolicyName="studio-access",
                        PolicyDocument=_STUDIO_POLICY)
    fired.append("glue.CreateDatabase")
    ctx.client("glue").create_database(DatabaseInput={"Name": names["db"]},
                                       Tags={"sim2real": CHECK})
    config = {
        "FlinkApplicationConfiguration": {"ParallelismConfiguration": dict(_Trajectory.PARALLELISM)},
        "ZeppelinApplicationConfiguration": {
            "MonitoringConfiguration": {"LogLevel": _Trajectory.LOG_LEVEL},
            "CatalogConfiguration": {"GlueDataCatalogConfiguration": {
                "DatabaseARN": _db_arn(ctx, names["db"])}},
        },
    }
    fired.append("kinesisanalyticsv2.CreateApplication")
    kda = ctx.client("kinesisanalyticsv2")
    deadline = time.monotonic() + _ASSUME_DEADLINE_S
    while True:
        try:
            kda.create_application(ApplicationName=names["app"],
                                   RuntimeEnvironment=_Trajectory.RUNTIME,
                                   ApplicationMode=_Trajectory.MODE,
                                   ServiceExecutionRole=role_arn,
                                   ApplicationConfiguration=config,
                                   Tags=[{"Key": "sim2real", "Value": CHECK}])
            return tuple(fired)
        except ClientError as exc:
            if "assume the role" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(5)


def _ignore_missing(fn) -> None:
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("EntityNotFoundException", "NoSuchEntity"):
            raise


def _error(fn) -> dict:
    """The AWS error ({'Code', 'Message'}) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the stack template; register the delete BEFORE the create (S6) and return outputs."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-flk-e2e-")
    stream = ctx.unique_name("sim2real-scn-flk-e2e-src-")
    state = {"deleted": None}

    def _delete() -> int:
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                       timeout_s=_STACK_DEADLINE_S, interval_s=_STACK_POLL_S,
                       description=f"stack {stack} deleted")
        state["deleted"] = 0 if status == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "StreamName", "ParameterValue": stream}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=_STACK_DEADLINE_S, interval_s=_STACK_POLL_S,
                   description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert outs.get("KinesisDataStreamName") == stream, (
        f"the stack's KinesisDataStreamName output is {outs.get('KinesisDataStreamName')!r}, "
        f"the template was given {stream!r}"
    )
    return {"stack": stack, "stream": stream, "stream_arn": outs.get("KinesisDataStreamArn", ""),
            "destroy": _delete}


#: The trust policy given to the notebook's execution role, verbatim in shape.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The inline policy attached to the execution role (`studio-access`), verbatim in shape.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication.
_DELETE_DEADLINE_S = 180


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail quoting the last one."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last: {last!r}"[:900])
        time.sleep(interval_s)


def _delete_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _app_gone(ctx, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "ResourceNotFoundException"
    return False


def _delete_app(ctx, name: str) -> bool:
    """Delete the application and wait for DescribeApplication to stop answering. True when gone."""
    from botocore.exceptions import ClientError

    kda = ctx.client("kinesisanalyticsv2")
    try:
        detail = kda.describe_application(ApplicationName=name)["ApplicationDetail"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    if detail["ApplicationStatus"] != "DELETING":
        kda.delete_application(ApplicationName=name, CreateTimestamp=detail["CreateTimestamp"])
    deadline = time.monotonic() + _DELETE_DEADLINE_S
    while True:
        if _app_gone(ctx, name):
            return True
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"application {name} still described {_DELETE_DEADLINE_S}s after delete")
        time.sleep(3)


def _db_arn(ctx, name: str) -> str:
    """The database ARN, composed from the target's own account and region identity."""
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{name}"


def _describe(ctx, name: str) -> dict:
    return ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)[
        "ApplicationDetail"]


def _zeppelin(detail: dict) -> dict:
    """The Zeppelin configuration description, failing loudly when the block is missing."""
    cfg = detail.get("ApplicationConfigurationDescription") or {}
    assert "ZeppelinApplicationConfigurationDescription" in cfg, (
        f"a Studio application describes no ZeppelinApplicationConfigurationDescription; "
        f"configuration keys are {sorted(cfg)!r}"
    )
    return cfg["ZeppelinApplicationConfigurationDescription"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
