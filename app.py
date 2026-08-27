__version__ = "0.3.0"
import argparse
import json
from urllib.request import Request
from common import serve
from security_utils import bounded_read, open_no_redirect

ALLOWED_ECOSYSTEMS={'PyPI','npm','Go','Maven','NuGet','crates.io','Packagist','RubyGems'}
def analyze(values):
    ecosystem=values.get('ecosystem','').strip(); name=values.get('name','').strip(); version=values.get('version','').strip()
    if ecosystem not in ALLOWED_ECOSYSTEMS: return {'error':'unsupported ecosystem; use one of the documented OSV ecosystems'}
    if not name or len(name)>256 or not version or len(version)>128 or any(ord(c)<32 for c in name+version): return {'error':'package name/version is empty, too long, or contains control characters'}
    payload=json.dumps({'package':{'name':name,'ecosystem':ecosystem},'version':version}).encode(); req=Request('https://api.osv.dev/v1/query',data=payload,headers={'Content-Type':'application/json','User-Agent':'defensive-osv-checker/2.0'},method='POST')
    try:
        with open_no_redirect(req,timeout=8) as response: data=json.loads(bounded_read(response).decode('utf-8'))
        if not isinstance(data,dict): return {'error':'OSV response was not an object'}
        vulns=data.get('vulns',[])
        if vulns is None: vulns=[]
        if not isinstance(vulns,list): return {'error':'OSV response vulnerability list was invalid'}
        safe=[]
        for vulnerability in vulns[:100]:
            if not isinstance(vulnerability,dict): continue
            safe.append({'id':str(vulnerability.get('id',''))[:128],'summary':str(vulnerability.get('summary',''))[:500],'modified':str(vulnerability.get('modified',''))[:64]})
        return {'package':{'ecosystem':ecosystem,'name':name,'version':version},'vulnerability_count':len(vulns),'vulnerabilities':safe,'truncated':len(vulns)>100,'note':'Single-package lookup only; use a lockfile-aware dependency workflow for production decisions.'}
    except Exception as exc: return {'error':f'OSV lookup failed: {type(exc).__name__}'}
def main():
    parser=argparse.ArgumentParser(description='Query OSV for one dependency version.')
    parser.add_argument('ecosystem',nargs='?'); parser.add_argument('name',nargs='?'); parser.add_argument('version',nargs='?'); parser.add_argument('--web',action='store_true'); parser.add_argument('--port',type=int,default=8089)
    parser.add_argument('--version',action='version',version=__version__)
    args=parser.parse_args()
    if args.web: serve('OSV Dependency Scanner',[('ecosystem','Ecosystem','text','PyPI or npm'),('name','Package name','text','requests'),('version','Version','text','2.31.0')],analyze,args.port)
    elif args.ecosystem and args.name and args.version: print(json.dumps(analyze({'ecosystem':args.ecosystem,'name':args.name,'version':args.version}),indent=2))
    else: parser.print_help()
if __name__=='__main__': main()
