"""Offline checks only; does not execute ES|QL or KQL."""
from pathlib import Path
import csv, json, re, ipaddress
P=Path(__file__).resolve().parents[1]
def need(x,msg):
    if not x: raise AssertionError(msg)
eqs=list(P.glob('elastic/queries/**/*.esql'))
kqs=list(P.glob('sentinel/queries/**/*.kql'))+list(P.glob('defender/queries/*.kql'))
ds=list(P.glob('elastic/dashboards/*.json'))
ws=list(P.glob('sentinel/workbooks/*.json'))
need(len(ds)==2 and len(ws)==4,'template count')
for f in ds:
    d=json.loads(f.read_text()); occupied=set()
    need('experimental' in d['title'],'status')
    for panel in d['panels']:
        g=panel['grid']
        need(0<=g['x']<48 and g['x']+g['w']<=48 and min(g['h'],g['w'])>0 and g['y']>=0,'grid')
        cells={(x,y) for x in range(g['x'], g['x']+g['w']) for y in range(g['y'],g['y']+g['h'])}
        need(not cells & occupied,'overlap');occupied|=cells
        c=panel['config'];q=(c.get('data_source') or c['layers'][0]['data_source'])['query']
        source=(P/'elastic/queries'/f.stem/(panel['id']+'.esql')).read_text().strip()
        need(q.replace('@timestamp >= ?_tstart AND @timestamp <= ?_tend','@timestamp >= NOW() - 1 hour AND @timestamp <= NOW()')==source,'ES|QL drift')
        need('?_tstart' in q and '?_tend' in q and 'logs-*.access-*' in q,'time or scope')
for f in ws:
    d=json.loads(f.read_text())
    need(d['version']=='Notebook/1.0','workbook version')
    slug,profile=f.stem.rsplit('-',1)
    need(any(i['type']==9 and i['content']['parameters'][0]['name']=='TimeRange' for i in d['items']),'time parameter')
    for item in d['items']:
        if item['type']!=3:continue
        c=item['content']
        q=(P/'sentinel/queries'/profile/slug/(item['name']+'.kql')).read_text().strip()
        need(c['query']==q.replace('\n| where TimeGenerated >= ago(1h) and TimeGenerated <= now()',''),'KQL drift')
        need(c['timeContextFromParameter']=='TimeRange' and c['resourceType']=='microsoft.operationalinsights/workspaces','context')
for f in [*eqs,*kqs]:
    t=f.read_text()
    need(bool(t.strip()),'empty query')
    need(not re.search(r'(?i)\b(?:api[_-]?key|password|client_secret)\s*[:=]',t),'possible secret')
    need(not re.search(r'/subscriptions/[0-9a-f-]{36}',t,re.I),'resource id')
    # check literals; patterns in regex and filenames aren't addresses.
    for ip in re.findall(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])',t):
        try:a=ipaddress.ip_address(ip)
        except ValueError:continue
        if ip=='4.0.30319.0':continue # not a valid IPv4 address
        need(a in ipaddress.ip_network('192.0.2.0/24'),'unexpected literal IP')
    if 'ioc-disabled' in f.name:
        need('192.0.2.1' in t and ('WHERE false' in t or ',false' in t) and 'disabled' in f.name,'IOC default')
for f in (P/'lookups').glob('*.csv'):
    rows=list(csv.DictReader(f.open()))
    need(rows and all(r['enabled']=='0' for r in rows),'enabled example')
print(f'PASS: {len(ds)} Elastic templates, {len(ws)} Sentinel templates, {len(eqs)} ES|QL and {len(kqs)} KQL files; query consistency, grid and disabled samples. No engine execution.')
