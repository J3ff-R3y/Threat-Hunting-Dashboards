#!/usr/bin/env python3
"""Static JSON and cross-reference checks; does not execute SPL or validate a Splunk runtime."""
import argparse
import json
from collections import Counter
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
TOKEN = re.compile(r'\$([A-Za-z_][\w.]*)\$')


def validate(path, dashboard, quick_start=False):
    ds, vis, inputs, layout = (dashboard[k] for k in ('dataSources','visualizations','inputs','layout'))
    tokens = {x['options']['token'] for x in inputs.values()} | set(dashboard.get('defaults',{}).get('tokens',{}).get('default',{}))
    assert all(x['options'].get('defaultValue') is not None for x in inputs.values()), 'Input has no default'
    assert {x['item'] for x in layout['structure'] if x['type']=='block'} == set(vis), 'Visualization layout mismatch'
    assert set(layout['globalInputs']) | {x['item'] for x in layout['structure'] if x['type']=='input'} == set(inputs), 'Input layout mismatch'
    for i, block in enumerate(layout['structure']):
        a = block['position']; assert a['x']>=0 and a['y']>=0 and a['w']>0 and a['h']>0
        assert a['x']+a['w']<=layout['options']['width'] and a['y']+a['h']<=layout['options']['height'], block['item']
        for other in layout['structure'][i+1:]:
            b = other['position']
            assert not (a['x'] < b['x']+b['w'] and b['x'] < a['x']+a['w'] and a['y'] < b['y']+b['h'] and b['y'] < a['y']+a['h']), (block['item'],other['item'],'overlap')
    chains=Counter()
    for key,source in ds.items():
        q=source['options']['query']
        assert q.strip() and '|s$' not in q, (key,'empty query or unsupported token filter')
        assert all(t.split('.')[0] in tokens for t in TOKEN.findall(q)), (key,'missing token')
        if source['type']=='ds.chain':
            parent=source['options']['extend']; assert parent in ds and parent!=key and 'queryParameters' not in source['options']; chains[parent]+=1
        if quick_start:
            assert not re.search(r'\blookup\s+public_dashboard_',q), (key,'Quick Start must not need CSV installation')
        for lookup in re.findall(r'\blookup\s+([\w.]+\.csv)',q):
            assert (ROOT/'lookups'/lookup).exists(),(key,lookup)
        q=TOKEN.sub('TOKEN',q); stack=[]; quoted=False; escaped=False
        for ch in q:
            if escaped: escaped=False; continue
            if quoted and ch=='\\': escaped=True; continue
            if ch=='"': quoted=not quoted; continue
            if quoted: continue
            if ch in '([': stack.append(ch)
            elif ch in ')]': assert stack and stack.pop()=={')':'(',']':'['}[ch], (key,'delimiter mismatch')
        assert not quoted and not stack, (key,'unclosed delimiter')
    if quick_start:
        discovery = ds['ds_discovery']['options']['query'].split('\n', 1)[0].lower()
        assert not any(term in discovery for term in ('firewall','fortigate','fgt_traffic','wineventlog','sysmon','akamai','*waf*','pan*traffic')), 'Optional integration leaked into core web discovery'
        assert 'sourcetype=*iis*' in discovery and 'sourcetype=*nginx*access*' in discovery, 'Core web discovery scope missing'
    assert max(chains.values(),default=0)<=10,'Too many direct chain searches'
    for key, v in vis.items():
        assert all(x in ds for x in v.get('dataSources',{}).values()),(key,'invalid data source')
        for h in v.get('eventHandlers',[]):
            assert all(t['token'] in tokens for t in h.get('options',{}).get('tokens',[])),(key,'undefined drilldown token')
    print(f'PASS {path}: {len(vis)} visualizations, {len(ds)} data sources')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('paths',nargs='*',type=Path);args=p.parse_args()
    if args.paths:
        for path in args.paths:validate(path, json.loads(path.read_text(encoding='utf-8')))
        return
    optional=json.loads((ROOT/'optional-searches.json').read_text(encoding='utf-8'))
    for path in sorted((ROOT/'dashboards').glob('*.json')):
        d=json.loads(path.read_text(encoding='utf-8'));validate(path.name,d,quick_start=True)
        for feature in optional.get(path.name,{}).values():
            for stanza, values in feature.items():d[stanza].update(values)
        validate(path.name+' (optional enabled)',d)

if __name__=='__main__':main()
