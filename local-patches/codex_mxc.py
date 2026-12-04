#!/usr/bin/env python3
"""Run this host's Codex homes on upstream's MXC Windows sandbox.

The patched legacy backend (windows.sandbox = "elevated") enforces policy by
writing persistent ACEs for path-derived capability SIDs onto the real
filesystem and reconciling them through mutable registries. Every fix to it
turned up the next defect in the same machinery (bosun area rethink
codex-repatch/hot-area-rethink-owed). Upstream's MXC backend enforces a
per-process OS policy instead: no ACE writes, no cap_sid, no deny-read state.

MXC's workspace profile reads volume-wide, while the legacy backend never
granted reads of credential folders in the user profile. `stage` keeps that
parity with a named permission profile, `workspace-mxc`, that extends the
built-in `:workspace` profile and denies what the legacy backend excluded
(codex-rs/windows-sandbox-rs/src/setup.rs, rust-v0.174.0): the profile folders
in USERPROFILE_ROOT_EXCLUSIONS, and each profile folder that ~/.ssh/config
(with its Includes) names in a path directive. `--deny PATH` adds more.

MXC reads only drive-letter volumes implicitly (mxc-sandbox windows.rs,
GetLogicalDrives). A volume mounted on a folder alone, such as a Dev Drive at
~/git, is unreadable outside the command's writable roots, so a worktree on one
such volume cannot read its main checkout's .git on another. The profile grants
read on every folder mount point the volume API reports. Run `stage` again
after mounting one; `check` reports the home as not staged until then.

Network and filesystem stay as they were: the profile is offered only for a home
whose effective selection it reproduces, the built-in workspace profile, either
named (`default_permissions = ":workspace"`, network restricted) or implied by
`sandbox_mode = "workspace-write"` (network from
`[sandbox_workspace_write].network_access`, with no extra writable roots or tmp
exclusions). Anything else is refused, as is `[windows] allow_mxc = false`.

For each Codex home (~/.codex and every ~/.codex-* holding a config.toml), `stage`
sets `default_permissions = "workspace-mxc"` and `[windows] sandbox = "mxc"`
and writes the profile between `# codex-mxc:start` and `# codex-mxc:end`; the
start line records the original two settings. Everything else in the file is
kept byte for byte, and the result must parse and differ only in the managed
settings, or nothing is written. The first stage keeps the original as
config.toml.pre-mxc. `check` reports homes not staged (exit 1). `rollback`
restores the recorded settings and removes the block, only in a home that
carries one; the patched legacy build stays installed for it.

Usage: python codex_mxc.py stage|check|rollback [--home DIR] [--deny PATH]...
"""
import argparse
import fnmatch
import glob
import json
import os
from pathlib import Path, PureWindowsPath
import re
import sys
import tempfile
import tomllib

PROFILE = 'workspace-mxc'
START = '# codex-mxc:start'
END = '# codex-mxc:end'
STAGED = {'default_permissions': PROFILE, 'sandbox': 'mxc'}
# codex-rs/windows-sandbox-rs/src/setup.rs USERPROFILE_ROOT_EXCLUSIONS (rust-v0.174.0).
EXCLUSIONS = ('.ssh', '.tsh', '.brev', '.gnupg', '.aws', '.azure', '.kube',
              '.docker', '.config', '.npm', '.pki', '.terraform.d')
# codex-rs/windows-sandbox-rs/src/ssh_config_dependencies.rs (rust-v0.174.0).
SSH_PATH_DIRECTIVES = ('certificatefile', 'controlpath', 'globalknownhostsfile', 'identityagent',
                       'identityfile', 'revokedhostkeys', 'userknownhostsfile')
GLOB_CHARS = set('*?[]{}')
# T3 Code sends each sandboxed turn a legacy sandbox mode (pingdotgg/t3code#48999).
# Codex keeps the session's deny entries through that override
# (from_legacy_sandbox_policy_preserving_deny_entries), so the credential denies
# hold in T3 turns, but it rebuilds the allow rules: the mount-point read grants
# do not reach them, and git in a T3 worktree on a letterless Dev Drive cannot
# read the main checkout's .git in a sandboxed (non-full-access) T3 turn.
DEFAULT_SKIP = ()
DONE = {'stage': 'staged', 'rollback': 'rolled back'}
HEADER = re.compile(r'^\s*\[\[?\s*(?P<key>[^\]]+?)\s*\]\]?\s*(#.*)?$')


class StageError(Exception):
    pass


def toml_literal(value):
    if "'" in value or '\n' in value:
        raise StageError(f'path cannot be a TOML literal string: {value!r}')
    return f"'{value}'"


def exact_path(value):
    path = PureWindowsPath(value)
    if not path.is_absolute():
        raise StageError(f'not an absolute Windows path: {value!r}')
    if GLOB_CHARS & set(str(path)):
        raise StageError(f'path would be read as a glob by Codex: {value!r}')
    return str(path)


def volume_mount_folders():
    """Folder mount points of every local volume (not drive letters), via the Win32 volume API."""
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.FindFirstVolumeW.restype = wintypes.HANDLE
    kernel.FindFirstVolumeW.argtypes = [wintypes.LPWSTR, wintypes.DWORD]
    kernel.FindNextVolumeW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD]
    kernel.FindVolumeClose.argtypes = [wintypes.HANDLE]
    kernel.GetVolumePathNamesForVolumeNameW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    name = ctypes.create_unicode_buffer(1024)
    handle = kernel.FindFirstVolumeW(name, len(name))
    if handle in (None, wintypes.HANDLE(-1).value):
        return []
    folders = []
    try:
        while True:
            size = wintypes.DWORD(0)
            names = ctypes.create_unicode_buffer(32768)
            if kernel.GetVolumePathNamesForVolumeNameW(name.value, names, len(names), ctypes.byref(size)):
                for path in ctypes.wstring_at(ctypes.addressof(names), size.value).split('\0'):
                    if path and len(path.rstrip('\\')) > 2:  # skip drive letters such as C:\
                        folders.append(path.rstrip('\\'))
            if not kernel.FindNextVolumeW(handle, name, len(name)):
                break
    finally:
        kernel.FindVolumeClose(handle)
    return sorted(folders)


def _ssh_args(line):
    line = line.strip()
    if not line or line.startswith('#'):
        return None, []
    match = re.match(r'(\S+?)\s*(?:=\s*|\s+)(.*)$', line)
    if not match:
        return None, []
    args = re.findall(r'"([^"]*)"|(\S+)', match.group(2))
    return match.group(1).lower(), [quoted or bare for quoted, bare in args]


def _profile_path(arg, profile, base=None):
    if arg.lower() == 'none':
        return None
    arg = arg.replace('%d', str(profile))
    if arg == '~' or arg.startswith(('~/', '~\\')):
        arg = str(profile) + arg[1:]
    path = Path(arg)
    if not path.is_absolute():
        if base is None:
            return None
        path = base / path
    return path


def ssh_dependency_children(profile):
    """Profile folders that ~/.ssh/config and its Includes name in a path directive."""
    profile = Path(profile)
    ssh = profile / '.ssh'
    found, seen = set(), set()

    def visit(config, depth):
        key = os.path.normcase(str(config))
        if depth > 32 or key in seen:
            return
        seen.add(key)
        try:
            text = config.read_text(encoding='utf-8', errors='replace')
        except OSError:
            return
        for line in text.splitlines():
            directive, args = _ssh_args(line)
            if directive == 'include':
                for arg in args:
                    pattern = _profile_path(arg, profile, ssh)
                    for include in sorted(glob.glob(str(pattern))) if pattern else []:
                        found.add(Path(include))
                        visit(Path(include), depth + 1)
            elif directive in SSH_PATH_DIRECTIVES:
                for arg in args:
                    path = _profile_path(arg, profile)
                    if path is not None:
                        found.add(path)

    visit(ssh / 'config', 0)
    children = set()
    for path in found:
        try:
            relative = path.relative_to(profile)
        except ValueError:
            continue
        if relative.parts:
            children.add(relative.parts[0])
    return sorted(children, key=str.lower)


def profile_block(original, profile_root, network, denies=(), read_roots=()):
    root = PureWindowsPath(exact_path(profile_root))
    deny_paths, seen = [], set()
    for path in [str(root / name) for name in EXCLUSIONS] + [exact_path(p) for p in denies]:
        if path.lower() not in seen:
            seen.add(path.lower())
            deny_paths.append(path)
    reads = [exact_path(p) for p in read_roots
             if not any(exact_path(p).lower().startswith(d.lower()) for d in deny_paths)]
    lines = [
        f'{START} {json.dumps(original, sort_keys=True)} (codex-repatch local-patches/codex_mxc.py; edits here are replaced)',
        f'[permissions.{PROFILE}]',
        'description = "Workspace write on MXC, denying the legacy backend\'s profile credential folders"',
        'extends = ":workspace"',
        '',
        f'[permissions.{PROFILE}.filesystem]',
    ]
    lines += [f'{toml_literal(path)} = "deny"' for path in deny_paths]
    lines += [f'{toml_literal(path)} = "read"' for path in reads]
    lines += ['', f'[permissions.{PROFILE}.network]', f'enabled = {"true" if network else "false"}', END]
    return lines


def split_block(lines):
    """Lines without the managed block (and the blank line before it), and its recorded original."""
    starts = [i for i, line in enumerate(lines) if line.startswith(START)]
    ends = [i for i, line in enumerate(lines) if line.strip() == END]
    if not starts and not ends:
        return lines, None
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        raise StageError('codex-mxc markers are unbalanced')
    match = re.match(re.escape(START) + r' (\{.*?\})', lines[starts[0]])
    if not match:
        raise StageError('codex-mxc start line does not record the original settings')
    original = json.loads(match.group(1))
    begin = starts[0] - 1 if starts[0] > 0 and not lines[starts[0] - 1].strip() else starts[0]
    return lines[:begin] + lines[ends[0] + 1:], original


def set_top_level(lines, key, value):
    first_header = next((i for i, line in enumerate(lines) if HEADER.match(line)), len(lines))
    pattern = re.compile(rf'^\s*{re.escape(key)}\s*=')
    for i in range(first_header):
        if pattern.match(lines[i]):
            return lines[:i] + ([f'{key} = "{value}"'] if value is not None else []) + lines[i + 1:]
    if value is None:
        return lines
    return lines[:first_header] + [f'{key} = "{value}"'] + lines[first_header:]


def set_windows_sandbox(lines, value):
    """Set or remove [windows] sandbox; return (lines, found) where found is False without [windows]."""
    for i, line in enumerate(lines):
        match = HEADER.match(line)
        if not match or match.group('key') != 'windows' or line.lstrip().startswith('[['):
            continue
        end = next((j for j in range(i + 1, len(lines)) if HEADER.match(lines[j])), len(lines))
        for j in range(i + 1, end):
            if re.match(r'^\s*sandbox\s*=', lines[j]):
                return lines[:j] + ([f'sandbox = "{value}"'] if value is not None else []) + lines[j + 1:], True
        if value is None:
            return lines, True
        return lines[:i + 1] + [f'sandbox = "{value}"'] + lines[i + 1:], True
    return lines, False


def settings(parsed):
    windows = parsed.get('windows')
    return {
        'default_permissions': parsed.get('default_permissions'),
        'sandbox': windows.get('sandbox') if isinstance(windows, dict) else None,
    }


def network_for(parsed):
    """Network access of the selection the profile replaces; StageError when it cannot reproduce it."""
    windows = parsed.get('windows')
    if isinstance(windows, dict) and windows.get('allow_mxc') is False:
        raise StageError('[windows] allow_mxc = false forbids MXC')
    selection = parsed.get('default_permissions')
    if selection == ':workspace':
        return False  # named built-in profile: [sandbox_workspace_write] does not apply
    if selection is None and parsed.get('sandbox_mode') == 'workspace-write':
        legacy = parsed.get('sandbox_workspace_write') or {}
        if legacy.get('writable_roots') or legacy.get('exclude_tmpdir_env_var') or legacy.get('exclude_slash_tmp'):
            raise StageError('[sandbox_workspace_write] has writable roots or tmp exclusions the profile does not carry')
        return bool(legacy.get('network_access', False))
    raise StageError(f'default_permissions={selection!r}, sandbox_mode={parsed.get("sandbox_mode")!r}: '
                     'only the built-in workspace selection is migrated')


def expected_after(old, target, with_profile):
    """The parsed config `old` should become: only the managed settings change."""
    new = dict(old)
    for key, value in (('default_permissions', target['default_permissions']),):
        if value is None:
            new.pop(key, None)
        else:
            new[key] = value
    windows = dict(new.get('windows') or {})
    if target['sandbox'] is None:
        windows.pop('sandbox', None)
    else:
        windows['sandbox'] = target['sandbox']
    if windows:
        new['windows'] = windows
    else:
        new.pop('windows', None)
    permissions = dict(new.get('permissions') or {})
    permissions.pop(PROFILE, None)
    if with_profile is not None:
        permissions[PROFILE] = with_profile
    if permissions:
        new['permissions'] = permissions
    else:
        new.pop('permissions', None)
    return new


def render(text, mode, profile_root, denies=(), read_roots=()):
    """The config text after `mode` ('stage' or 'rollback'); StageError when it cannot be done safely."""
    if text.startswith('\ufeff'):
        raise StageError('config.toml starts with a byte order mark; left unchanged')
    try:
        old = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise StageError(f'config.toml does not parse ({error})') from None
    if 'windows' in old and not isinstance(old['windows'], dict):
        raise StageError('windows is not a table')
    newline = '\r\n' if '\r\n' in text else '\n'
    lines, original = split_block(text.split(newline))
    if mode == 'rollback':
        if original is None:
            raise StageError('not staged by codex_mxc.py; left unchanged')
        target = {'default_permissions': original.get('default_permissions'),
                  'sandbox': original.get('sandbox')}
    else:
        if original is None:
            original = settings(old)
            network = network_for(old)
        else:
            replaced = dict(old)
            for key, value in (('default_permissions', original.get('default_permissions')),
                               ('sandbox_mode', old.get('sandbox_mode'))):
                if value is None:
                    replaced.pop(key, None)
                else:
                    replaced[key] = value
            network = network_for(replaced)
        target = STAGED
    lines = set_top_level(lines, 'default_permissions', target['default_permissions'])
    lines, has_windows = set_windows_sandbox(lines, target['sandbox'])
    if mode == 'stage' and 'windows' in old and not has_windows:
        raise StageError('[windows] is not a plain table header in config.toml; left unchanged')
    block = []
    if mode == 'stage':
        block = profile_block(original, profile_root, network, denies, read_roots)
        if not has_windows:
            block = block[:-1] + ['', '[windows]', f'sandbox = "{target["sandbox"]}"', END]
    if block:
        tail = []
        while lines and lines[-1] == '':
            tail.append(lines.pop())
        lines += [''] + block + tail  # keep the original end, final newline or not
    result = newline.join(lines)
    try:
        parsed = tomllib.loads(result)
    except tomllib.TOMLDecodeError as error:
        raise StageError(f'rewrite would not parse ({error}); left unchanged') from None
    profile = parsed.get('permissions', {}).get(PROFILE) if mode == 'stage' else None
    expected = expected_after(old, target, profile)
    if mode == 'rollback' and not has_windows:
        expected.get('windows', {}).pop('sandbox', None)
        if expected.get('windows') == {}:
            expected.pop('windows')
    if parsed != expected:
        raise StageError('rewrite changed settings outside the managed ones; left unchanged')
    return result


def codex_homes(home):
    homes = []
    for path in sorted(Path(home).glob('.codex*')):
        config = path / 'config.toml'
        if path.is_dir() and (path.name == '.codex' or path.name.startswith('.codex-')) and config.is_file():
            homes.append(path)
    return homes


def read_exact(path):
    with open(path, encoding='utf-8', newline='') as handle:
        return handle.read()


def write_atomic(path, text, before=None):
    if path.is_symlink():
        raise StageError(f'{path.name} is a link; left unchanged')
    handle = tempfile.NamedTemporaryFile('w', encoding='utf-8', newline='', dir=path.parent,
                                         prefix=f'.{path.name}.', delete=False)
    temp = Path(handle.name)
    try:
        with handle:
            handle.write(text)
        if before is not None and path.stat().st_mtime_ns != before:
            raise StageError(f'{path.name} changed while planning; run again')
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def run(mode, home, skip=DEFAULT_SKIP, denies=(), profile_root=None, read_roots=None):
    homes = [path for path in codex_homes(home)
             if not any(fnmatch.fnmatch(path.name, pattern) for pattern in skip)]
    if not homes:
        print(f'no Codex homes under {home}')
        return 1
    if profile_root is None:
        profile_root = os.environ.get('USERPROFILE') or str(Path.home())
    try:
        if read_roots is None:
            read_roots = volume_mount_folders() if os.name == 'nt' else []
        denies = [str(PureWindowsPath(profile_root) / child)
                  for child in ssh_dependency_children(profile_root)] + list(denies)
    except Exception as error:  # noqa: BLE001 - report and stop rather than stage partial denies
        print(f'cannot list mount points or ssh config dependencies: {error}')
        return 1
    failed = 0
    for path in homes:
        config = path / 'config.toml'
        label = path.name
        try:
            before = config.stat().st_mtime_ns
            text = read_exact(config)
            if mode == 'check':
                current = settings(tomllib.loads(text))
                staged = render(text, 'stage', profile_root, denies, read_roots) == text
                print(f'{label}: {"on MXC" if staged else "not staged"} '
                      f'(default_permissions={current["default_permissions"]}, sandbox={current["sandbox"]})')
                failed += not staged
                continue
            new = render(text, mode, profile_root, denies, read_roots)
            if new == text:
                print(f'{label}: already {DONE[mode]}')
                continue
            backup = config.with_name('config.toml.pre-mxc')
            if mode == 'stage' and not backup.exists():
                write_atomic(backup, text)
            write_atomic(config, new, before)
            print(f'{label}: {DONE[mode]}')
        except Exception as error:  # noqa: BLE001 - one home's failure must not stop the others
            print(f'{label}: {error}')
            failed += 1
    return 1 if failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('mode', choices=('stage', 'check', 'rollback'))
    parser.add_argument('--home', default=str(Path.home()), help='folder holding the Codex homes')
    parser.add_argument('--deny', action='append', default=[], metavar='PATH',
                        help='another absolute path the profile denies')
    args = parser.parse_args(argv)
    return run(args.mode, args.home, DEFAULT_SKIP, args.deny)


if __name__ == '__main__':
    sys.exit(main())
