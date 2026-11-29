"""Encrypted cross-PC migration for calibrated QQ/WeChat databases.

The migration package contains only databases needed by the local reader and
the verified key cache entries for those files.  It is encrypted with a
password-derived AES-GCM key, so it can be moved on removable media without
exposing chat data or database keys in plaintext.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from project_core import ROOT, project_path

MAGIC = b'CNPACK1\x00'
FORMAT = 'ChatNotice-migration'
FORMAT_VERSION = 1
PACKAGE_SUFFIX = '.cnpack'
CHUNK_SIZE = 1024 * 1024
KDF_ITERATIONS = 600_000
MAX_HEADER = 4096
MAX_MANIFEST = 1024 * 1024
MAX_MEMBERS = 20_000
QQ_DATABASES = ('nt_msg.db', 'group_info.db', 'group_msg_fts.db')


def _password_bytes(password: str) -> bytes:
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError('迁移密码至少需要 8 位')
    if len(password) > 1024:
        raise ValueError('迁移密码过长')
    return password.encode('utf-8')


def _derive_key(password: str, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    if not 100_000 <= iterations <= 2_000_000:
        raise ValueError('迁移包使用了不支持的密钥派生参数')
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=iterations)
    return kdf.derive(_password_bytes(password))


def _nonce(prefix: bytes, counter: int) -> bytes:
    return prefix + struct.pack('>I', counter)


def _header(kdf: dict) -> bytes:
    return json.dumps(kdf, ensure_ascii=True, separators=(',', ':')).encode('ascii')


def encrypt_file(source: Path, destination: Path, password: str) -> None:
    """Stream-encrypt a file with password-derived AES-GCM chunks."""
    salt = os.urandom(16)
    prefix = os.urandom(8)
    kdf = {'format': FORMAT, 'version': FORMAT_VERSION, 'kdf': 'pbkdf2-sha256',
           'iterations': KDF_ITERATIONS, 'salt': base64.b64encode(salt).decode('ascii'),
           'nonce_prefix': base64.b64encode(prefix).decode('ascii'),
           'chunk_size': CHUNK_SIZE}
    header = _header(kdf)
    key = _derive_key(password, salt)
    cipher = AESGCM(key)
    temporary = destination.with_name(destination.name + '.tmp')
    try:
        with source.open('rb') as reader, temporary.open('wb') as writer:
            writer.write(MAGIC)
            writer.write(struct.pack('>I', len(header)))
            writer.write(header)
            counter = 0
            while True:
                chunk = reader.read(CHUNK_SIZE)
                if chunk:
                    encrypted = cipher.encrypt(
                        _nonce(prefix, counter), chunk, header + struct.pack('>I', counter))
                    writer.write(struct.pack('>I', len(encrypted)))
                    writer.write(encrypted)
                    counter += 1
                if len(chunk) < CHUNK_SIZE:
                    break
            marker = cipher.encrypt(
                _nonce(prefix, counter), b'CNEND', header + struct.pack('>I', counter))
            writer.write(struct.pack('>I', len(marker)))
            writer.write(marker)
            writer.write(struct.pack('>I', 0))
            writer.flush()
            os.fsync(writer.fileno())
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def decrypt_file(source: Path, destination: Path, password: str) -> None:
    """Decrypt a stream package, rejecting truncation, reordering and bad passwords."""
    temporary = destination.with_name(destination.name + '.tmp')
    try:
        with source.open('rb') as reader, temporary.open('wb') as writer:
            if reader.read(len(MAGIC)) != MAGIC:
                raise ValueError('不是 ChatNotice 迁移包')
            raw_length = reader.read(4)
            if len(raw_length) != 4:
                raise ValueError('迁移包头部不完整')
            length = struct.unpack('>I', raw_length)[0]
            if not 0 < length <= MAX_HEADER:
                raise ValueError('迁移包头部长度异常')
            header = reader.read(length)
            if len(header) != length:
                raise ValueError('迁移包头部不完整')
            try:
                kdf = json.loads(header.decode('ascii'))
            except (UnicodeError, ValueError):
                raise ValueError('迁移包头部损坏') from None
            if (kdf.get('format') != FORMAT or kdf.get('version') != FORMAT_VERSION
                    or kdf.get('kdf') != 'pbkdf2-sha256' or kdf.get('chunk_size') != CHUNK_SIZE):
                raise ValueError('不支持的迁移包格式')
            try:
                salt = base64.b64decode(kdf['salt'], validate=True)
                prefix = base64.b64decode(kdf['nonce_prefix'], validate=True)
                iterations = int(kdf['iterations'])
            except (KeyError, ValueError, TypeError):
                raise ValueError('迁移包密钥参数损坏') from None
            if len(salt) != 16 or len(prefix) != 8:
                raise ValueError('迁移包密钥参数损坏')
            cipher = AESGCM(_derive_key(password, salt, iterations))
            counter = 0
            ended = False
            while True:
                raw_length = reader.read(4)
                if len(raw_length) != 4:
                    raise ValueError('迁移包不完整')
                length = struct.unpack('>I', raw_length)[0]
                if length == 0:
                    break
                if length > CHUNK_SIZE + 32:
                    raise ValueError('迁移包分块长度异常')
                encrypted = reader.read(length)
                if len(encrypted) != length:
                    raise ValueError('迁移包不完整')
                try:
                    plain = cipher.decrypt(
                        _nonce(prefix, counter), encrypted,
                        header + struct.pack('>I', counter))
                except InvalidTag:
                    raise ValueError('密码错误或迁移包已损坏') from None
                counter += 1
                if plain == b'CNEND':
                    ended = True
                    continue
                if ended:
                    raise ValueError('迁移包分块顺序异常')
                writer.write(plain)
            if not ended:
                raise ValueError('迁移包不完整')
            if reader.read(1):
                raise ValueError('迁移包尾部异常')
            writer.flush()
            os.fsync(writer.fileno())
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _safe_relative(value: str) -> PurePosixPath:
    text = str(value).replace('\\', '/')
    path = PurePosixPath(text)
    if not text or path.is_absolute() or any(part in ('', '.', '..') for part in path.parts):
        raise ValueError('迁移包包含不安全路径')
    if any(':' in part for part in path.parts) or '\x00' in text:
        raise ValueError('迁移包包含不安全路径')
    return path


def _source_files(platform: str, database_dir: Path) -> list[Path]:
    if platform == 'wechat':
        candidates = [database_dir / 'contact' / 'contact.db']
        candidates += sorted((database_dir / 'message').glob('*.db'))
        candidates += sorted((database_dir / 'session').glob('*.db'))
    elif platform == 'qq':
        candidates = [database_dir / name for name in QQ_DATABASES]
    else:
        raise ValueError('不支持的平台')
    return [path for path in candidates if path.is_file()]


def _page(path: Path, platform: str) -> bytes:
    with path.open('rb') as handle:
        handle.seek(1024 if platform == 'qq' else 0)
        return handle.read(4096)


def _verify_key(platform: str, path: Path, key_hex: str) -> bool:
    import cipher
    try:
        raw = bytes.fromhex(key_hex)
        page = _page(path, platform)
        if len(page) != 4096:
            return False
        if platform == 'wechat':
            keys = cipher.derive_wechat_keys(raw, page)
        elif len(raw) == 32:
            keys = cipher.derive_qq_raw_keys(raw, page)
        else:
            keys = cipher.derive_qq_keys(raw, page)
        return cipher.verify_page(page, 1, keys)
    except (ValueError, TypeError):
        return False


def _config() -> dict:
    from desktop import setup_groups
    return setup_groups._config()


def _default_output() -> Path:
    folder = project_path('state/exports')
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    candidate = folder / f'ChatNotice-migration-{stamp}{PACKAGE_SUFFIX}'
    index = 1
    while candidate.exists():
        candidate = folder / f'ChatNotice-migration-{stamp}-{index}{PACKAGE_SUFFIX}'
        index += 1
    return candidate


def _zip_member(platform: str, relative: PurePosixPath) -> str:
    return f'payload/{platform}/{relative.as_posix()}'


def _build_sources(platforms: list[str] | None) -> tuple[list[dict], list[dict]]:
    from memory_reader import load_secrets
    config = _config()
    secrets = load_secrets()
    selected = set(platforms or ('qq', 'wechat'))
    sources = []
    warnings = []
    for source in (config.get('sources') or {}).values():
        platform = source.get('platform')
        if platform not in selected or platform not in ('qq', 'wechat'):
            continue
        database_dir = Path((source.get('paths') or {}).get('database_dir') or '')
        if not database_dir.is_dir():
            warnings.append({'source': source.get('name') or platform, 'error': '数据库目录不存在'})
            continue
        platform_keys = secrets.get(platform) or {}
        files = []
        sidecars = []
        for path in _source_files(platform, database_dir):
            key_hex = platform_keys.get(str(path.resolve()))
            if not key_hex or not _verify_key(platform, path, key_hex):
                warnings.append({'source': source.get('name') or platform,
                                 'file': path.name, 'error': '缺少可用密钥，已跳过'})
                continue
            relative = PurePosixPath(path.relative_to(database_dir).as_posix())
            files.append({'path': relative.as_posix(), 'key': key_hex, 'size': path.stat().st_size})
            wal = Path(str(path) + '-wal')
            if wal.is_file():
                sidecars.append({'path': (relative.as_posix() + '-wal'),
                                 'of': relative.as_posix(), 'size': wal.stat().st_size})
        if not files:
            warnings.append({'source': source.get('name') or platform,
                             'error': '没有可导出的数据库文件'})
            continue
        groups = [{'platform': platform, 'group_id': group.get('group_id'),
                   'name': group.get('name') or group.get('group_id'),
                   'enabled': bool(group.get('enabled'))}
                  for group in (config.get('groups') or {}).values()
                  if group.get('source_id') == source.get('id')]
        sources.append({'platform': platform, 'name': source.get('name') or platform,
                        'files': files, 'sidecars': sidecars, 'groups': groups,
                        'database_dir': database_dir})
    return sources, warnings


def export_package(password: str, platforms: list[str] | None = None,
                   output: str | Path | None = None) -> dict:
    _password_bytes(password)
    sources, warnings = _build_sources(platforms)
    if not sources:
        raise ValueError('没有可导出的来源；请先完成群聊标定')
    destination = Path(output) if output else _default_output()
    destination = destination.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='chatnotice-migration-', dir=str(destination.parent)))
    archive_path = work / 'payload.zip'
    snapshot_dir = work / 'snapshots'
    snapshot_dir.mkdir()
    manifest_sources = []
    file_count = 0
    try:
        with zipfile.ZipFile(archive_path, 'w', zipfile.ZIP_STORED, allowZip64=True) as archive:
            for source in sources:
                platform = source['platform']
                database_dir = source['database_dir']
                snapshot = snapshot_dir / platform
                for item in source['files']:
                    relative = _safe_relative(item['path'])
                    source_path = database_dir / Path(relative)
                    snapshot_path = snapshot / Path(relative)
                    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
                    from database_reader import capture_stable
                    capture_stable(source_path, snapshot_path)
                    archive.write(snapshot_path, _zip_member(platform, relative))
                    file_count += 1
                    for sidecar in source.get('sidecars') or []:
                        if sidecar.get('of') != relative.as_posix():
                            continue
                        wal_snapshot = Path(str(snapshot_path) + '-wal')
                        if wal_snapshot.is_file():
                            archive.write(wal_snapshot, _zip_member(
                                platform, PurePosixPath(sidecar['path'])))
                            file_count += 1
                manifest_sources.append({
                    'platform': platform,
                    'name': source['name'],
                    'files': source['files'],
                    'sidecars': source['sidecars'],
                    'groups': source['groups'],
                })
            manifest = {'format': FORMAT, 'version': FORMAT_VERSION,
                        'created_at': datetime.now().isoformat(timespec='seconds'),
                        'sources': manifest_sources,
                        'media_included': False,
                        'note': '仅包含已标定群读取所需的加密数据库与密钥；不包含图片/文件媒体。'}
            archive.writestr('manifest.json', json.dumps(manifest, ensure_ascii=False, indent=2))
        encrypt_file(archive_path, destination, password)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return {'path': str(destination), 'size': destination.stat().st_size,
            'files': file_count,
            'sources': [{'platform': item['platform'], 'name': item['name'],
                         'groups': len(item['groups'])} for item in manifest_sources],
            'warnings': warnings}


def _pick_package() -> Path:
    script = (
        'Add-Type -AssemblyName System.Windows.Forms;'
        '$dialog = New-Object System.Windows.Forms.OpenFileDialog;'
        '$dialog.Title = "选择 ChatNotice 迁移包";'
        '$dialog.Filter = "ChatNotice 迁移包 (*.cnpack)|*.cnpack|所有文件 (*.*)|*.*";'
        'if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) '
        '{ [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; '
        'Write-Output $dialog.FileName }'
    )
    result = subprocess.run(
        ['powershell', '-NoProfile', '-STA', '-Command', script],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
        timeout=180, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    value = (result.stdout or '').strip()
    if not value:
        raise ValueError('未选择迁移包')
    return Path(value)


def _extract_member(archive: zipfile.ZipFile, member: str, target: Path) -> None:
    info = archive.getinfo(member)
    if (info.external_attr >> 16) & 0o170000 == 0o120000:
        raise ValueError('迁移包包含不允许的链接')
    target.parent.mkdir(parents=True, exist_ok=True)
    with archive.open(info) as reader, target.open('wb') as writer:
        shutil.copyfileobj(reader, writer, 1024 * 1024)


def import_package(password: str, package: str | Path | None = None,
                   destination: str | Path | None = None) -> dict:
    _password_bytes(password)
    source_package = Path(package) if package else _pick_package()
    source_package = source_package.resolve()
    if not source_package.is_file():
        raise ValueError('迁移包不存在')
    root = Path(destination).resolve() if destination else (
        project_path('state/imported') / datetime.now().strftime('%Y%m%d-%H%M%S'))
    root.mkdir(parents=True, exist_ok=False)
    work = Path(tempfile.mkdtemp(prefix='chatnotice-import-', dir=str(root.parent)))
    archive_path = work / 'payload.zip'
    imported = []
    try:
        decrypt_file(source_package, archive_path, password)
        with zipfile.ZipFile(archive_path) as archive:
            names = archive.namelist()
            if len(names) > MAX_MEMBERS:
                raise ValueError('迁移包文件过多')
            if 'manifest.json' not in names:
                raise ValueError('迁移包缺少 manifest')
            manifest_info = archive.getinfo('manifest.json')
            if manifest_info.file_size > MAX_MANIFEST:
                raise ValueError('迁移包 manifest 过大')
            manifest = json.loads(archive.read('manifest.json').decode('utf-8'))
            if (not isinstance(manifest, dict) or manifest.get('format') != FORMAT
                    or manifest.get('version') != FORMAT_VERSION
                    or not isinstance(manifest.get('sources'), list)):
                raise ValueError('迁移包 manifest 无效')
            for member in names:
                if member == 'manifest.json':
                    continue
                relative = _safe_relative(member)
                if len(relative.parts) < 3 or relative.parts[0] != 'payload' or relative.parts[1] not in ('qq', 'wechat'):
                    raise ValueError('迁移包包含未知文件')
            from memory_reader import merge_verified_secrets
            from desktop import setup_groups
            for source in manifest['sources']:
                if not isinstance(source, dict) or source.get('platform') not in ('qq', 'wechat'):
                    raise ValueError('迁移包来源无效')
                platform = source['platform']
                base = root / platform
                database_dir = base / ('db_storage' if platform == 'wechat' else 'nt_db')
                media_dir = base / 'nt_data'
                account_dir = base
                files = source.get('files')
                if not isinstance(files, list) or not files:
                    raise ValueError('迁移包来源没有数据库文件')
                key_map = {}
                for item in files:
                    if not isinstance(item, dict) or not isinstance(item.get('key'), str):
                        raise ValueError('迁移包密钥字段无效')
                    relative = _safe_relative(item['path'])
                    member = _zip_member(platform, relative)
                    if member not in names:
                        raise ValueError('迁移包缺少数据库文件')
                    target = database_dir / Path(relative)
                    _extract_member(archive, member, target)
                    key_map[str(target.resolve())] = item['key']
                for item in source.get('sidecars') or []:
                    if not isinstance(item, dict):
                        continue
                    relative = _safe_relative(item['path'])
                    member = _zip_member(platform, relative)
                    if member in names:
                        _extract_member(archive, member, database_dir / Path(relative))
                merge_verified_secrets(platform, key_map)
                if platform == 'wechat':
                    paths = {'account_dir': str(account_dir.resolve()),
                             'database_dir': str(database_dir.resolve())}
                else:
                    media_dir.mkdir(parents=True, exist_ok=True)
                    paths = {'database_dir': str(database_dir.resolve()),
                             'media_dir': str(media_dir.resolve())}
                source_id = setup_groups._configure_source(
                    platform, paths, setup_groups._config())
                groups = [{'source_id': source_id,
                           'group_id': str(group.get('group_id')),
                           'name': group.get('name') or str(group.get('group_id')),
                           'enabled': bool(group.get('enabled'))}
                          for group in source.get('groups') or []
                          if isinstance(group, dict) and group.get('group_id')]
                if groups:
                    setup_groups.save_groups(groups)
                status, error = setup_groups._check(source_id)
                imported.append({'platform': platform, 'source_id': source_id,
                                 'path': str(base), 'files': len(files),
                                 'groups': len(groups), 'status': status,
                                 'error': error})
        return {'path': str(root), 'sources': imported,
                'files': sum(item['files'] for item in imported),
                'groups': sum(item['groups'] for item in imported)}
    except Exception:
        shutil.rmtree(root, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='ChatNotice 跨电脑加密迁移')
    commands = parser.add_subparsers(dest='command', required=True)
    export = commands.add_parser('export', help='导出加密迁移包')
    export.add_argument('--platform', action='append', choices=['qq', 'wechat'])
    export.add_argument('--output')
    export.add_argument('--password')
    load = commands.add_parser('import', help='导入加密迁移包')
    load.add_argument('--package', required=True)
    load.add_argument('--destination')
    load.add_argument('--password')
    args = parser.parse_args(argv)
    password = args.password or getpass.getpass('迁移密码（至少 8 位）: ')
    if args.command == 'export':
        result = export_package(password, args.platform, args.output)
    else:
        result = import_package(password, args.package, args.destination)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())