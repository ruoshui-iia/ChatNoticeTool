"""Read-only ChatNotice QQ diagnosis.

Exports table structure/counts, key-cache status, source check, group-list
status and a bounded read error. It never exports chat text or key values.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from agent_config import AgentConfig
from database_reader import open_database
from groups import qq_groups


def quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def run_cli(root: Path, script: str, args: list[str]) -> dict:
    command = [sys.executable, '-B', '-X', 'utf8', str(root / script), *args]
    result = subprocess.run(command, cwd=str(root), capture_output=True,
                            text=True, encoding='utf-8', errors='replace', timeout=300)
    try:
        data = json.loads(result.stdout)
    except ValueError:
        return {'exit': result.returncode,
                'error': (result.stderr or result.stdout or '')[-800:]}
    return {'exit': result.returncode, **data}


def main() -> int:
    root = Path(__file__).resolve().parent
    config = AgentConfig(root)
    value = config.load()
    sources = [item for item in (value.get('sources') or {}).values()
               if item.get('platform') == 'qq']
    report = {'root': str(root), 'ok': False, 'tables': {}, 'group_list': {},
              'qq_groups': {}, 'errors': []}
    secrets_path = root / 'state' / 'secrets.dpapi'
    report['key_cache'] = {
        'path': str(secrets_path),
        'exists': secrets_path.is_file(),
        'size': secrets_path.stat().st_size if secrets_path.is_file() else None,
    }
    try:
        from memory_reader import load_secrets
        secrets = load_secrets()
        report['key_cache']['opened'] = True
        report['key_cache']['platform_key_counts'] = {
            key: len(item) for key, item in secrets.items()
            if isinstance(item, dict)
        }
    except Exception as error:
        report['key_cache']['opened'] = False
        report['key_cache']['error'] = str(error)
    if not sources:
        report['error'] = '没有已配置的 QQ 来源，请先完成 QQ 授权'
    else:
        report['ok'] = True
        source = sources[0]
        source_id = source.get('id')
        report['source'] = {'id': source_id, 'name': source.get('name'),
                            'paths': source.get('paths', {})}
        report['source_check'] = run_cli(root, 'agent_setup.py',
                                         ['source', 'check', '--source', source_id])
        report['groups_list'] = run_cli(root, 'agent_setup.py',
                                        ['groups', 'list', '--source', source_id, '--limit', '5'])
        groups = value.get('groups') or {}
        qq_keys = [key for key, group in groups.items()
                   if group.get('enabled') and key.startswith('qq:')]
        if qq_keys:
            read = run_cli(root, 'agent_cli.py',
                           ['read', '--limit', '3', '--no-prepare-images',
                            '--group', qq_keys[0]])
            if read.get('ok') and isinstance(read.get('data'), dict):
                page = read['data']
                messages = page.get('messages') or []
                report['read_test'] = {
                    'ok': True,
                    'message_count': len(messages),
                    'latest_time': max((item.get('message', {}).get('time', '')
                                        for item in messages), default=''),
                    'next_cursor': page.get('next_cursor'),
                }
            else:
                report['read_test'] = {'ok': False,
                                       'error': read.get('error') or read.get('error') or read}
        else:
            report['read_test'] = {'ok': False, 'error': '没有已启用的 QQ 群'}
        client = config.client_config(source)
        try:
            with open_database(client, 'qq', 'group_info.db') as (connection, metadata):
                report['snapshot'] = metadata
                tables = [row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type IN ('table','view') "
                    "ORDER BY name")]
                for table in tables:
                    entry = {}
                    try:
                        columns = [dict(row) for row in connection.execute(
                            'PRAGMA table_info(' + quote(table) + ')')]
                        entry['columns'] = [{'name': column.get('name'),
                                             'type': column.get('type')}
                                            for column in columns]
                    except Exception as error:
                        entry['columns_error'] = str(error)
                    try:
                        entry['row_count'] = connection.execute(
                            'SELECT COUNT(*) FROM ' + quote(table)).fetchone()[0]
                    except Exception as error:
                        entry['row_count_error'] = str(error)
                    report['tables'][table] = entry
                try:
                    columns = [row[1] for row in connection.execute(
                        'PRAGMA table_info("group_list")')]
                    report['group_list']['columns'] = columns
                    report['group_list']['row_count'] = connection.execute(
                        'SELECT COUNT(*) FROM "group_list"').fetchone()[0]
                    if '60001' in columns and '60007' in columns:
                        rows = connection.execute(
                            'SELECT "60001","60007" FROM "group_list" LIMIT 8').fetchall()
                        report['group_list']['sample'] = [
                            {'group_id': str(row[0]), 'name': row[1]} for row in rows]
                except Exception as error:
                    report['errors'].append({'stage': 'group_list', 'error': str(error)})
        except Exception as error:
            report['errors'].append({'stage': 'open_group_info', 'error': str(error)})
        try:
            result = qq_groups(client)
            report['qq_groups'] = {
                'count': len(result.get('groups') or []),
                'sample': (result.get('groups') or [])[:8],
            }
        except Exception as error:
            report['qq_groups'] = {'error': str(error)}
    output = root / 'qq-group-schema-report.json'
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n',
                      encoding='utf-8')
    print('written:', output)
    print('key_cache:', json.dumps(report.get('key_cache', {}), ensure_ascii=False))
    print('source_check:', json.dumps(report.get('source_check', {}), ensure_ascii=False)[:500])
    print('read_test:', json.dumps(report.get('read_test', {}), ensure_ascii=False)[:800])
    return 0 if report.get('ok') else 2


if __name__ == '__main__':
    raise SystemExit(main())