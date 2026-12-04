#!/usr/bin/env python3
"""Compare deterministic fixtures against a Git revision in disposable PostgreSQL.

No real model or target requests. Run from any directory; output is JSON.
Requires the local test container used by test-isolated.py.
"""
import io, json, os, re, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path
root=Path(__file__).resolve().parent.parent
baseline=sys.argv[1] if len(sys.argv)>1 else '4d57e7f'
fixture='server/progress_benchmark_test.go'
pattern='Test(UnverifiedFindingReporterBenchmark|PlannerNoProgressWakeupBenchmark)'
def run(path,old):
    env=os.environ.copy()
    env['ARTEX_BENCH_EXPECT_PLANNER']='6' if old else '3'
    env['ARTEX_BENCH_EXPECT_REPORTS']='1' if old else '0'
    result=subprocess.run([sys.executable,'scripts/test-isolated.py','./server','-run',pattern,'-count=1','-v'],cwd=path,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if result.returncode:
        print(result.stdout,file=sys.stderr);raise SystemExit(result.returncode)
    calls,tokens=re.search(r'planner_calls=(\d+), fixture_tokens=(\d+)',result.stdout).groups()
    reports=re.search(r'premature_report_jobs=(\d+)',result.stdout).group(1)
    return dict(planner_calls=int(calls),mock_tokens=int(tokens),premature_report_jobs=int(reports))
with tempfile.TemporaryDirectory(prefix='artex-benchmark-') as directory:
    dest=Path(directory)
    archive=subprocess.check_output(['git','archive',baseline],cwd=root)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tf:tf.extractall(dest,filter='data')
    (dest/'scripts').mkdir(exist_ok=True)
    for name in [fixture,'scripts/test-isolated.py','config.json']:shutil.copy2(root/name,dest/name)
    os.chmod(dest/'config.json',0o600)
    before=run(dest,True)
after=run(root,False)
print(json.dumps({'baseline':baseline,'scenario':'Six planner wake-ups without new evidence; three scans of one unverified candidate','baseline_metrics':before,'current_metrics':after,'limitation':'Token counts are fixed mock-provider usage, not production savings.'},indent=2))
