#!/usr/bin/env python3
"""Run each Go test package in a fresh disposable local PostgreSQL database.

The local artex-pg container must exist. Credentials are read from config.json
without printing them. Production database names are never passed to dropdb.
"""
import json, os, subprocess, sys, urllib.parse, uuid
from pathlib import Path
root = Path(__file__).resolve().parent.parent
config = json.loads((root / 'config.json').read_text())['database']
if config.get('dsn'):
    url = urllib.parse.urlparse(config['dsn'])
else:
    url = urllib.parse.urlparse('postgresql://' + urllib.parse.quote(config['user'], safe='') + ':' + urllib.parse.quote(config['password'], safe='') + '@' + config['host'] + ':' + str(config['port']) + '/' + config['dbname'] + '?sslmode=' + config.get('sslmode', 'disable'))
if url.hostname not in ('localhost', '127.0.0.1') or url.port != 5433:
    raise SystemExit('This helper requires the isolated local artex-pg container on port 5433.')
args=sys.argv[1:]
packages=[]
while args and not args[0].startswith('-'):
    packages.append(args.pop(0))
packages=packages or ['./...']
resolved=subprocess.check_output(['go','list',*packages],cwd=root,text=True).splitlines()
result=0
for package in resolved:
    name='artex_'+uuid.uuid4().hex[:12]+'_test'
    assert name.endswith('_test') and name != url.path.lstrip('/')
    user=urllib.parse.unquote(url.username or 'artex')
    subprocess.run(['docker','exec','artex-pg','createdb','-U',user,name],check=True)
    try:
        env=os.environ.copy()
        env['ARTEX_PG_DSN']=urllib.parse.urlunparse(url._replace(path='/'+name))
        run=subprocess.run(['go','test',package,*args],cwd=root,env=env)
        result=max(result,run.returncode)
    finally:
        subprocess.run(['docker','exec','artex-pg','dropdb','--force','-U',user,name],check=True)
raise SystemExit(result)
