"""Build-only preflight or a single authorized SKDP residual job. Run at the public repo root."""
import argparse
import collections
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path("Assurance/Components/SKDP")
MODEL = ROOT / "Formal/skdp-kex.spthy"
MAP = ROOT / "Formal/correspondence.json"
HARNESS = ROOT / "Harness/residual.c"
FREEZE = "a18507258c31543424883bd08794c87613b1e144"
DIGEST = "970a047792d038b4c8fddae36ddbc52c81770df9d222cd55b11df44eb395c586"
UNITS = ("skdp", "skdpplatform", "skdpclient", "skdpserver")
QSC = ("acp aes arrayutils async consoleutils cpuidex csp intutils ipinfo memutils netutils "
       "rcs rdp sha2 sha3 socket socketbase socketclient socketserver stringutils sysutils timerex timestamp")
INSTALL = {
    "maude.zip": ("https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-linux-x86_64.zip",
                  "72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c"),
    "tamarin.tar.gz": ("https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz",
                       "201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6")
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path):
    return json.loads(Path(path).read_bytes())


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n")


def output(*args, cwd="."):
    return subprocess.check_output(args, cwd=cwd, text=True, timeout=45).strip()


def check_inputs(job_id, pin, hosted):
    plan = load("Assurance/campaign.json")
    manifest = plan["residual_manifest"]
    stated = manifest.pop("integrity")["sha256"]
    encoded = json.dumps(manifest, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    require(hashlib.sha256(encoded).hexdigest() == stated == DIGEST, "Manifest digest mismatch")
    job = next(x for x in manifest["jobs"] if x["job_id"] == job_id)
    require(job["execution_status"] == "planned" and not job["actual_job_id"], "Job already recorded")
    require(not set(manifest["exclusions"]["completed_jobs"]).intersection([job_id]), "Completed job")
    require(not plan.get("residual_results", {}).get(job_id), "Result already retained")
    baseline = manifest["baseline"]
    require(output("git", "rev-parse", "HEAD:Source/SKDP") == baseline["source_tree"], "SKDP tree mismatch")
    for name, rev in [("HEAD", "qsc_revision"), ("HEAD:Source/QSC", "qsc_source_tree")]:
        require(output("git", "rev-parse", name, cwd=pin) == baseline[rev], "QSC mismatch")
    require(not output("git", "status", "--porcelain", "--", "Source/QSC", cwd=pin), "Modified QSC")
    catalog = load("Assurance/index.json")["registers"]
    for key, expected in manifest["record_sha256"].items():
        file = Path("Assurance", catalog[key])
        original = subprocess.check_output(["git", "show", f"{FREEZE}:{file}"])
        require(hashlib.sha256(original).hexdigest() == expected, "Freeze mismatch " + key)
    for x in load(ROOT / "Analysis/source-review.json")["files"]:
        require(digest(x["file"]) == x["current_sha256"], "Source drift " + x["file"])
    for x in load(ROOT / "Configurations/baseline.json")["source_manifest"]:
        if not (x["path"].startswith("Source/SKDP/") and x["path"].endswith((".c", ".h"))):
            require(digest(x["path"]) == x["sha256"], "Changed baseline input " + x["path"])
    for key in ("execution_manifest", "serialization_manifest", "wire_manifest", "lifecycle_manifest"):
        for field in ("workflow", "harness"):
            require(digest(plan[key][field]) == plan[key][field + "_sha256"], "Changed completed inputs")
    rows = {x["property_id"]: x for x in load("Assurance/applicability.json")["properties"]}
    for prop in job["property_ids"]:
        require(rows[prop]["status"] == "blocked" and rows[prop]["residual_obligation"], "No open gap " + prop)
    require(job["test_ids"] == [job_id + "-" + p for p in job["property_ids"]], "Case ID mismatch")
    if hosted:
        env = os.environ
        require(env["GITHUB_REPOSITORY"] == "QRCS-CORP/SKDP" and env["GITHUB_REF"] == "refs/heads/main"
                and env["GITHUB_EVENT_NAME"] == "workflow_dispatch" and env["GITHUB_RUN_ATTEMPT"] == "1", "Only an authorized manual dispatch is eligible")
        require(env["APPROVED_REVISION"] == env["GITHUB_SHA"] == output("git", "rev-parse", "HEAD"),
                "Approval revision mismatch")
        ready = plan["residual_preparation"]
        require(ready["manifest_sha256"] == DIGEST and ready["freeze_commit"] == FREEZE, "Wrong readiness record")
        require(ready["jobs"][job_id]["test_ids"] == job["test_ids"], "Case assignment changed")
        require(ready["jobs"][job_id]["preflight"] == "accepted" and ready["jobs"][job_id]["execution_status"] == "not_run",
                "Preparation incomplete or already executed")
        require(set(ready["input_sha256"]) == {str(MODEL), str(MAP), str(HARNESS), str(HARNESS.with_suffix(".py")),
                                               ".github/workflows/skdp-residual.yml"}, "Runner input inventory mismatch")
        require(ready["runner_commit"] == output("git", "rev-parse", "HEAD^")
                and FREEZE == output("git", "rev-parse", "HEAD^^"), "Unreviewed runner revision")
        for path, expected in ready["input_sha256"].items():
            require(digest(path) == expected, "Runner input drift " + path)
        require(platform.machine() == "x86_64" and platform.freedesktop_os_release()["VERSION_ID"] == "24.04"
                and env["RUNNER_OS"] == "Linux", "Wrong runner")
    return job, manifest["contracts"][job["contract"]]


def build(job, contract, pin, evidence, hosted):
    compiler = output("gcc", "--version").splitlines()[0]
    gcov = output("gcov", "--version").splitlines()[0]
    require(compiler == contract["compiler"] and gcov == compiler.replace("gcc ", "gcov ", 1), "Wrong GCC or gcov")
    qsc = pin / "Source/QSC"
    wraps = ["qsc_acp_generate", "qsc_timestamp_epochtime_seconds"]
    if job["job_id"] == "RES-AES256":
        wraps += ["recv", "send", "socket"]
    exe = Path(job["command"]) if hosted else evidence / Path(job["command"]).name
    exe.parent.mkdir(exist_ok=True)
    args = ["gcc", *shlex.split(contract["flags"]), "-I" + str(qsc), "-ISource/SKDP",
            *job["defines"], *[f"Source/SKDP/{u}.c" for u in UNITS], str(HARNESS),
            *[str(qsc / (u + ".c")) for u in QSC.split()], *["-Wl,--wrap=" + s for s in wraps],
            "-pthread", "-lm", "-o", str(exe)]
    with (evidence / "build.log").open("w") as log:
        print(compiler, gcov, shlex.join(args), sep="\n", file=log, flush=True)
        subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=320)
    symbols = output("nm", "--defined-only", str(exe))
    require(all(re.search(r"\b__wrap_" + s + r"$", symbols, re.M) for s in wraps), "Missing service double")
    require(all((exe.parent / f"{exe.name}-{u}.gcno").is_file() for u in UNITS), "Missing coverage notes")
    required = ("__asan_init", "__ubsan_handle_", "__gcov_init")
    references = output("nm", str(exe))
    require(all(s in references for s in required), "Missing instrumentation")
    (evidence / "binary.sha256").write_text(f"{digest(exe)}  {exe}\n")
    return exe


def install_tools(directory):
    directory.mkdir(parents=True, exist_ok=False)
    for name, (url, expected) in INSTALL.items():
        target = directory / name
        subprocess.run(["curl", "-fsSL", "--max-time", "120", url, "-o", str(target)], check=True)
        require(digest(target) == expected, "Tool archive drift " + name)
        shutil.unpack_archive(target, directory / name.split(".")[0])
    for name in ("maude", "tamarin-prover"):
        binary, = [p for p in directory.rglob(name) if p.is_file()]
        binary.chmod(0o755)
        if name == "maude":
            os.environ["MAUDE_LIB"] = str(binary.parent)
        os.environ["PATH"] = str(binary.parent) + os.pathsep + os.environ["PATH"]


def prepare_model(job, evidence, hosted):
    if hosted:
        install_tools((Path(os.environ["RUNNER_TEMP"]) / "skdp-kex-tools").resolve())
    require(output("maude", "--version") == "3.5.1", "Wrong Maude")
    version = output("tamarin-prover", "--version")
    require("tamarin-prover 1.12.0," in version and "Maude version 3.5.1" in version, "Wrong Tamarin")
    for path in (MODEL, MAP):
        shutil.copyfile(path, evidence / path.name)
    (evidence / "model.sha256").write_text(f"{digest(MODEL)}  {MODEL.name}\n")
    objective_map = load(MAP)["objectives"]
    original = {x["property_id"]: x for x in load(ROOT / "Formal/objectives.json")["objectives"]}
    require([x["test_id"] for x in objective_map] == job["test_ids"], "Wrong proof register")
    model = MODEL.read_text()
    formulas = re.findall(r'(?ms)^lemma\s+(\w+)(?:\s*\[reuse\])?:\s*(exists-trace|all-traces)\s*"([^"]+)"', model)
    require(len(formulas) == len(objective_map) == 16, "Wrong number of formulas")
    for row in objective_map:
        key = row["property_id"]
        lemma = key.replace("-", "_")
        kind = "exists-trace" if key == "FP-01" else "all-traces"
        require(row["lemma_id"] == lemma and row["statement"] == original[key]["statement"]
                and row["source_mapping"] == original[key]["source_mapping"], "Correspondence drift " + key)
        require(any(name == lemma and tag == kind and value.split() == row["formula"].split()
                    for name, tag, value in formulas), "Formula drift " + key)
    parsed = output("tamarin-prover", "--parse-only", MODEL.name, cwd=evidence)
    require(collections.Counter(re.findall(r"^lemma (\w+)", parsed, re.M)) ==
            collections.Counter(x["lemma_id"] for x in objective_map), "Parsed lemma mismatch")
    return version


def capture(job, evidence, native):
    """Run the frozen command exactly once. Preserve diagnostics even for nonzero exits."""
    log = evidence / ("run.log" if native else "proof.log")
    with log.open("wb") as out:
        err = (evidence / "sanitizers.log").open("wb") if native else out
        try:
            process = subprocess.run(shlex.split(job["command"]), cwd="." if native else evidence,
                                     timeout=job["resource_limits"]["process_seconds"],
                                     stdout=out, stderr=err, stdin=subprocess.DEVNULL)
            return process.returncode
        except subprocess.TimeoutExpired:
            return None
        finally:
            if native:
                err.close()


def collect_coverage(exe, evidence):
    """Keep the raw GCC records, including inline locations, distinct by translation unit."""
    counts = {}
    with (evidence / "gcov.log").open("w") as log:
        for unit in UNITS:
            stem = f"{exe.name}-{unit}"
            require((exe.parent / (stem + ".gcda")).is_file(), "Missing counters " + unit)
            subprocess.run(["gcov", "-b", "-c", "-j", str(exe.parent / (stem + ".gcno"))],
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=20)
            record = evidence / (stem + ".gcov.json.gz")
            Path(record.name).replace(record)
            with gzip.open(record, "rt") as data:
                files = json.load(data)["files"]
            source = Path("Source/SKDP", unit + ".c")
            lines, = [x["lines"] for x in files if Path(x["file"]).resolve() == source.resolve()]
            branches = [b for line in lines for b in line["branches"]]
            counts[str(source)] = dict(sha256=digest(source), lines=len(lines),
                                       executed=sum(line["count"] > 0 for line in lines),
                                       branches=len(branches), taken=sum(b["count"] > 0 for b in branches))
            require(counts[str(source)]["executed"] > 0, "No observations for " + unit)
    write(evidence / "coverage.json", dict(raw=counts, feasible=None, reviewed=False))


def native_results(job, evidence, status, exe):
    text = (evidence / "run.log").read_text(errors="replace")
    lines = text.splitlines()
    rows = []
    for line in lines:
        if line.startswith("RESULT "):
            result = re.fullmatch(r"RESULT (AT-\d\d) (PASS|FAIL|HOLD) expected=(\S+) observed=(\S+)", line)
            require(result, "Malformed result " + line)
            prop, verdict, expected, observed = result.groups()
            rows.append(dict(property_id=prop, test_id=job["job_id"] + "-" + prop,
                             verdict=verdict, expected=expected, observed=observed))
    write(evidence / "cases.json", dict(cases=rows, exit_code=status, wire=job["wire"]))
    require(status == 0, "No successful exit")
    require([x["test_id"] for x in rows] == job["test_ids"], "Missing, duplicate or misassigned cases")
    require(lines[0] == "SKDP residual public conformance " + job["wire"], "Wrong compiled profile")
    require(len(lines) == len(rows) + 2 and lines[-1] == f"SUMMARY {len(rows)}/{len(rows)} PASS",
            "Invalid summary or unexpected diagnostic")
    require(all(x["verdict"] == "PASS" and x["expected"] == x["observed"] for x in rows),
            "Unresolved or contradictory postconditions")
    require(not (evidence / "sanitizers.log").stat().st_size, "Review runtime diagnostics")
    collect_coverage(exe, evidence)


def exchange_results(job, evidence, status):
    """A solver exit or a parsed statement is insufficient. Require each summary and the witness proof."""
    log = (evidence / "proof.log").read_text(errors="replace")
    body, marker, summary = log.rpartition("summary of summaries:")
    if not marker:
        summary = ""
    results = []
    for row in load(MAP)["objectives"]:
        name, tag = row["lemma_id"], row["quantifier"]
        found = re.findall(rf"(?m)^\s*{name}\s+\({tag}\):\s*([^\n]+)", summary)
        verdict = found[0].strip() if len(found) == 1 else None
        results.append(dict(lemma_id=name, test_id=row["test_id"], property_id=row["property_id"],
                            expected="verified", observed=verdict, verified=bool(verdict and
                            re.match(r"^verified\b", verdict))))
    witness = re.search(r"(?ms)^lemma FP_01\s*:.*?(?=^lemma |^end\s*$)", body)
    (evidence / "witness.txt").write_text(witness.group() if witness else "Witness proof unavailable\n")
    write(evidence / "verdicts.json", dict(model_sha256=digest(MODEL), exit_code=status, lemmas=results))
    require(status == 0 and all(x["verified"] for x in results), "Review incomplete or unverified statements")
    require(witness and "exists-trace" in witness.group() and re.search(r"\bSOLVED\b", witness.group()),
            "Missing solved witness")
    require(not re.search(r"(?i)warning:|wellformedness checks failed|analysis incomplete|unsupported version|"
                          r"\bfalsified\b|\bsorry\b", log), "Review prover diagnostics")


def prepare(job, contract, pin, evidence, hosted):
    if job["contract"] == "native":
        exe = build(job, contract, pin, evidence, hosted)
        if hosted:
            os.environ.update(contract["environment"])
            native_results(job, evidence, capture(job, evidence, True), exe)
    else:
        tool = prepare_model(job, evidence, hosted)
        if hosted:
            (evidence / "environment.txt").write_text(tool + "\n")
            exchange_results(job, evidence, capture(job, evidence, False))


def hosted_job(job, contract, pin):
    evidence = Path("evidence")
    evidence.mkdir()
    env = os.environ
    record = dict(job_id=job["job_id"], run_id=env["GITHUB_RUN_ID"], attempt=env["GITHUB_RUN_ATTEMPT"],
                  revision=env["GITHUB_SHA"], dispatch_actor=env["GITHUB_ACTOR"], manifest_sha256=DIGEST,
                  test_ids=job["test_ids"], command=job["command"], environment=contract.get("environment"),
                  qsc=env["QSC_PIN"], image=env.get("ImageVersion"), system=platform.platform(),
                  cpu_count=os.cpu_count(), memory=Path("/proc/meminfo").read_text().splitlines()[0],
                  available_bytes=shutil.disk_usage(".").free, cpu=output("lscpu"),
                  execution_status="blocked", analytical_disposition="pending", retention_status="pending")
    (evidence / "environment.txt").touch()
    try:
        require(record["available_bytes"] > job["resource_limits"]["artifact_MiB"] * 1024**2, "Insufficient output space")
        prepare(job, contract, pin, evidence, True)
        for pattern in contract["artifact_members"]:
            if pattern != "SHA256SUMS":
                require(any(evidence.glob(pattern)), "Missing " + pattern)
        record["execution_status"] = "pass"
    except Exception as error:
        record["diagnostic"] = str(error)
        for result in ("cases.json", "verdicts.json"):
            if (evidence / result).exists():
                code = load(evidence / result)["exit_code"]
                record["execution_status"] = "fail" if code not in (None, 0) else "inconclusive"
        raise
    finally:
        with (evidence / "environment.txt").open("a") as stream:
            print(json.dumps(record, indent=2), file=stream)
        files = sorted(evidence.iterdir())
        (evidence / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in files))
        subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=evidence, check=True)
        size = sum(p.stat().st_size for p in evidence.iterdir())
        if size > job["resource_limits"]["artifact_MiB"] * 1024**2:
            # Never upload a partial archive as primary evidence.
            evidence.rename("over-budget")
            evidence.mkdir()
            write(evidence / "incomplete.json", dict(job=job["job_id"], bytes=size, reason="archive limit",
                                                   execution_status="inconclusive", retention_status="unavailable"))
            shutil.copyfile("over-budget/SHA256SUMS", evidence / "omitted.sha256")
            (evidence / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in sorted(evidence.iterdir())))
            raise ValueError("Artifact exceeds the approved budget. Withhold acceptance.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["prepare", "hosted"])
    parser.add_argument("job")
    parser.add_argument("--qsc", type=Path, default=Path("qsc-pin"))
    args = parser.parse_args()
    hosted = args.mode == "hosted"
    job, contract = check_inputs(args.job, args.qsc, hosted)
    if hosted:
        hosted_job(job, contract, args.qsc)
    else:
        # Retain preflight logs for review without creating any product observations.
        directory = Path(tempfile.mkdtemp(prefix=args.job + "-"))
        print("Preflight directory", directory, flush=True)
        prepare(job, contract, args.qsc, directory, False)
        print(args.job, "compile/link only" if job["contract"] == "native" else "parse only")


if __name__ == "__main__":
    main()
