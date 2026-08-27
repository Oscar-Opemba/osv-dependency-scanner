import argparse
import json
from urllib.request import Request, urlopen
from common import serve

def analyze(values):
    ecosystem = values.get('ecosystem', '').strip()
    name = values.get('name', '').strip()
    version = values.get('version', '').strip()
    if not ecosystem or not name or not version: return {'error': 'Enter ecosystem, package name, and version.'}
    payload = json.dumps({'package': {'name': name, 'ecosystem': ecosystem}, 'version': version}).encode()
    req = Request('https://api.osv.dev/v1/query', data=payload, headers={'Content-Type':'application/json','User-Agent':'defensive-osv-checker/1.0'}, method='POST')
    with urlopen(req, timeout=8) as response: data = json.load(response)
    vulns = data.get('vulns', [])
    return {'package': {'ecosystem': ecosystem, 'name': name, 'version': version}, 'vulnerability_count': len(vulns), 'vulnerabilities': [{'id': v.get('id'), 'summary': v.get('summary'), 'modified': v.get('modified')} for v in vulns], 'note': 'Use a lockfile-aware dependency workflow for production decisions; this single-package lookup is a quick review aid.'}

def main():
    parser = argparse.ArgumentParser(description='Query OSV for one dependency version.')
    parser.add_argument('ecosystem', nargs='?'); parser.add_argument('name', nargs='?'); parser.add_argument('version', nargs='?'); parser.add_argument('--web', action='store_true'); parser.add_argument('--port', type=int, default=8089)
    args = parser.parse_args()
    if args.web: serve('OSV Dependency Scanner', [('ecosystem','Ecosystem','text','PyPI or npm'),('name','Package name','text','requests'),('version','Version','text','2.31.0')], analyze, args.port)
    elif args.ecosystem and args.name and args.version: print(json.dumps(analyze({'ecosystem':args.ecosystem,'name':args.name,'version':args.version}), indent=2))
    else: parser.print_help()

if __name__ == '__main__': main()
