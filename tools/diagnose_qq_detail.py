"""Detailed QQ database decrypt diagnostics.

Writes state/qq-detail.json. Never prints or exports keys or chat text.
Run by double-clicking 诊断QQ.bat inside the portable ChatNotice folder.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
ROOT = BASE if (BASE / 'project_core.py').is_file() else BASE.parent
sys.path.insert(0, str(ROOT))

import cipher  # noqa: E402
import database_reader  # noqa: E402
from agent_config import AgentConfig  # noqa: E402
from memory_reader import load_secrets  # noqa: E402
from project_core import project_path  # noqa: E402

PREFIX = 1024
DATABASES = ('group_info.db', 'group_msg_fts.db', 'nt_msg.db')


def _qq_config():
    config = AgentConfig(ROOT)
    value = config.load()
    for source in (value.get('sources') or {}).values():
        if source.get('platform') == 'qq':
            return config.client_config(source), source
    raise RuntimeError('配置里没有 QQ 来源')


def _page_keys(raw_hex: str, page1: bytes):
    raw = bytes.fromhex(raw_hex)
    if len(raw) == 32:
        return cipher.derive_qq_raw_keys(raw, page1)
    return cipher.derive_qq_keys(raw, page1)


def _verify_main(source: Path, keys, limit: int | None = None) -> dict:
    size = source.stat().st_size - PREFIX
    if size <= 0 or size % cipher.PAGE_SIZE:
        return {'total_pages': 0, 'error': 'unsupported size or page alignment',
                'size': size}
    file_pages = size // cipher.PAGE_SIZE
    with source.open('rb') as incoming:
        incoming.seek(PREFIX)
        first_page = incoming.read(cipher.PAGE_SIZE)
        if not cipher.verify_page(first_page, 1, keys):
            return {'file_pages': file_pages, 'total_pages': file_pages,
                    'checked_pages': 1, 'first_bad_page': 1, 'main_ok': False}
        first = cipher.decrypt_page(first_page, 1, keys)
        header_pages = int.from_bytes(first[28:32], 'big')
        total = header_pages if 0 < header_pages <= file_pages else file_pages
        checked = total if limit is None else min(total, limit)
        for number in range(2, checked + 1):
            if not cipher.verify_page(incoming.read(cipher.PAGE_SIZE), number, keys):
                return {'file_pages': file_pages, 'total_pages': total,
                        'preallocated_pages': file_pages - total,
                        'checked_pages': number, 'first_bad_page': number,
                        'main_ok': False}
    return {'file_pages': file_pages, 'total_pages': total,
            'preallocated_pages': file_pages - total,
            'checked_pages': checked, 'main_ok': True}


def _verify_wal(wal: Path, keys) -> dict:
    try:
        index = database_reader.inspect_wal(wal)
    except Exception as error:
        return {'present': True, 'size': wal.stat().st_size, 'error': str(error)[:300]}
    count = index['committed_frames']
    frame_pages = index['frames'][:count]
    result = {'present': True, 'size': wal.stat().st_size,
              'committed_frames': count, 'commit_pages': index['commit_pages'],
              'ignored_tail': index['ignored_tail'], 'wal_ok': True}
    with wal.open('rb') as incoming:
        for position, (offset, number) in enumerate(frame_pages, 1):
            incoming.seek(offset)
            if not cipher.verify_page(incoming.read(cipher.PAGE_SIZE), number, keys):
                result.update({'wal_ok': False, 'first_bad_frame': position,
                               'first_bad_page': number})
                break
    return result


def _database_report(client: dict, name: str, path: Path, raw_hex: str | None) -> dict:
    report = {'path': str(path), 'exists': path.is_file()}
    if not report['exists']:
        return report
    wal = Path(str(path) + '-wal')
    report.update({
        'size': path.stat().st_size,
        'wal_present': wal.is_file(),
        'wal_size': wal.stat().st_size if wal.is_file() else 0,
        'shm_present': Path(str(path) + '-shm').is_file(),
    })
    if not raw_hex:
        report['error'] = 'no cached key for this path'
        return report
    try:
        with path.open('rb') as handle:
            handle.seek(PREFIX)
            page1 = handle.read(cipher.PAGE_SIZE)
        keys = _page_keys(raw_hex, page1)
        report['key_length'] = len(bytes.fromhex(raw_hex))
        report['page1_ok'] = cipher.verify_page(page1, 1, keys)
        report['main'] = _verify_main(path, keys)
        report['wal'] = _verify_wal(wal, keys) if wal.is_file() else {'present': False}
    except Exception as error:
        report['verify_error'] = str(error)[:300]
    try:
        with database_reader.open_database(client, 'qq', name) as (connection, meta):
            connection.execute('SELECT COUNT(*) FROM sqlite_master').fetchone()
            report['open_ok'] = True
            report['open_meta'] = {key: meta.get(key) for key in
                                   ('wal_present', 'wal_committed_frames',
                                    'wal_ignored_tail', 'sqlite_quick_check')}
    except Exception as error:
        report['open_ok'] = False
        report['open_error'] = str(error)[:300]
    return report


def main() -> int:
    result = {'generated_at': datetime.now().isoformat(timespec='seconds'),
              'root': str(ROOT), 'databases': []}
    try:
        client, source = _qq_config()
        root = Path(client['qq']['database_dir'])
        result['source_id'] = source.get('id')
        result['database_dir'] = str(root)
        secrets = load_secrets().get('qq', {})
        result['cached_key_count'] = len(secrets)
        for name in DATABASES:
            path = root / name
            result['databases'].append(
                _database_report(client, name, path, secrets.get(str(path))))
    except Exception as error:
        result['fatal_error'] = str(error)[:500]
    out = project_path('state/qq-detail.json')
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n',
                   encoding='utf-8')
    print('诊断完成：' + str(out))
    for item in result.get('databases', []):
        main = item.get('main') or {}
        wal = item.get('wal') or {}
        print(f"{Path(item.get('path', '')).name}: page1={item.get('page1_ok')} "
              f"main_ok={main.get('main_ok')} bad_page={main.get('first_bad_page')} "
              f"wal_frames={wal.get('committed_frames')} wal_ok={wal.get('wal_ok')} "
              f"open_ok={item.get('open_ok')}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
