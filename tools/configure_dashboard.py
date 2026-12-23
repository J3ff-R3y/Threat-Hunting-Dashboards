#!/usr/bin/env python3
"""Optional, local-only helper. Generate customized Studio JSON; no Splunk access required."""
import argparse
import copy
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
DASHBOARDS = {
    'web': 'web-server-threat-hunting.json',
    'ai': 'ai-assisted-web-attack-hunting.json',
}
GROUPS = {
    'web': {
        'web_index': ['ds_base', 'ds_coverage_status', 'ds_log_quality'],
        'nginx_index': ['ds_nginx_proto', 'ds_nginx_fout_base', 'ds_nginx_versie'],
        'windows_index': ['ds_aspnet', 'ds_children'],
        'network_index': ['ds_ioc_events', 'ds_uitgaand'],
        'waf_index': ['ds_akamai'],
    },
    'ai': {
        'web_index': ['ds_vp', 'ds_gd', 'ds_dt', 'ds_dk', 'ds_coverage_status', 'ds_discovery'],
        'windows_index': ['ds_sys'],
        'network_index': ['ds_fw'],
    },
}

def index_pattern(value):
    if not re.fullmatch(r'[A-Za-z0-9_.\-*]+', value):
        raise argparse.ArgumentTypeError('Use one index name/pattern containing only letters, digits, dot, underscore, hyphen or *')
    return value


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('dashboard', choices=DASHBOARDS)
    p.add_argument('--output', type=Path, required=True, help='New local JSON path (must not exist)')
    p.add_argument('--enable', action='append', choices=['network_ioc', 'web_asset_egress'], default=[], help='Enable optional search (requires installed lookup; may be repeated)')
    for key in ['web', 'nginx', 'windows', 'network', 'waf']:
        p.add_argument(f'--{key}-index', type=index_pattern, default='*')
    args = p.parse_args()
    name = DASHBOARDS[args.dashboard]
    dashboard = json.loads((ROOT / 'dashboards' / name).read_text(encoding='utf-8'))
    optional = json.loads((ROOT / 'optional-searches.json').read_text(encoding='utf-8'))[name]
    for feature in args.enable:
        if feature not in optional:
            p.error(f'{feature} is unavailable for {args.dashboard}')
        for stanza, values in optional[feature].items():
            dashboard[stanza].update(copy.deepcopy(values))
    for group, ids in GROUPS[args.dashboard].items():
        val = getattr(args, group)
        for ds_id in ids:
            ds = dashboard['dataSources'][ds_id]
            ds['options']['query'] = ds['options']['query'].replace('index=*', f'index="{val}"')
    if args.dashboard == 'web':
        # Discovery follows independent IIS and NGINX scopes.
        discovery = dashboard['dataSources']['ds_discovery']['options']['query']
        discovery = discovery.replace('index=* sourcetype=*iis*', f'index="{args.web_index}" sourcetype=*iis*', 1)
        discovery = discovery.replace('index=*', f'index="{args.nginx_index}"', 1)
        dashboard['dataSources']['ds_discovery']['options']['query'] = discovery
        # Correlation has independent web and Windows scopes.
        q = dashboard['dataSources']['ds_proces']['options']['query']
        q = q.replace('index=* sourcetype=*iis*', f'index="{args.web_index}" sourcetype=*iis*', 1)
        q = q.replace('index=*', f'index="{args.windows_index}"', 1)
        dashboard['dataSources']['ds_proces']['options']['query'] = q
    with args.output.open('x', encoding='utf-8') as f:
        json.dump(dashboard, f, ensure_ascii=False, indent=2)
        f.write('\n')
    print(f'Created {args.output}. Web source discovery follows the configured index scopes; edit exact sourcetypes and field mappings as needed.')

if __name__ == '__main__':
    main()
