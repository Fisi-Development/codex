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
built-in `:workspace` profile and denies the legacy backend's exclusion list
(USERPROFILE_ROOT_EXCLUSIONS in codex-rs/windows-sandbox-rs/src/setup.rs).

The profile also grants read on each junction under the profile that mounts a
whole volume (a Dev Drive with no drive letter, such as ~/git): MXC reads only
enumerated volumes implicitly, so without it a T3 worktree cannot read its main
checkout's .git on another such volume. Run `stage` again after adding one;
`check` reports the home as not staged until then.

For each Codex home (~/.codex and every ~/.codex-* holding a config.toml,
except T3 Code's ~/.codex-hub-* homes unless --all; see DEFAULT_SKIP),
`stage` sets:
  default_permissions = "workspace-mxc"
  [windows] sandbox   = "mxc"
and writes the profile between `# codex-mxc:start` and `# codex-mxc:end`.
Everything else in the file is kept byte for byte; the result must parse and
differ from the old file in those settings alone, or nothing is written.
`check` reports homes not staged (exit 1). `rollback` restores the legacy
settings (default_permissions = ":workspace", sandbox = "elevated") and removes
the block; the patched build stays installed for that.

Usage: python codex_mxc.py stage|check|rollback [--home DIR]
"""
import argparse
import fnmatch
import os
from pathlib import Path, PureWindowsPath
import re
import sys
import tempfile
import tomllib

PROFILE = 'workspace-mxc'
START = '# codex-mxc:start'
END = '# codex-mxc:end'
LEGACY = {'default_permissions': ':workspace', 'sandbox': 'elevated'}
STAGED = {'default_permissions': PROFILE, 'sandbox': 'mxc'}
# codex-rs/windows-sandbox-rs/src/setup.rs USERPROFILE_ROOT_EXCLUSIONS (rust-v0.174.0).
EXCLUSIONS = ('.ssh', '.tsh', '.brev', '.gnupg', '.aws', '.azure', '.kube',
              '.docker', '.config', '.npm', '.pki', '.terraform.d')
# T3 Code's Codex homes. T3 sends each sandboxed turn a legacy `workspace-write`
# policy, which replaces default_permissions, so the profile's credential denies
# and volume read grants never reach those turns (checked 4 Dec 2026 on T3
# 0.1.14-nightly.20261204 with Codex 0.174.0). Managed requirements cannot carry
# the denies either: `[permissions.filesystem] deny_read` rejects full access,
# T3's default mode. These homes stay on the legacy backend until T3 sends the
# configured profile; `--all` stages them anyway.
DONE = {'stage': 'staged', 'rollback': 'rolled back'}
DEFAULT_SKIP = ('.codex-hub-*',)
HEADER = re.compile(r'^\s*\[\[?\s*(?P<key>[^\]]+?)\s*\]\]?\s*(#.*)?$')


class StageError(Exception):
    pass


def toml_literal(value):
    if "'" in value or '\n' in value:
        raise StageError(f'path cannot be a TOML literal string: {value!r}')
    return f"'{value}'"


def mounted_read_roots(home, depth=2):
    """Junctions under the profile that mount a whole volume (`Volume{...}`).

    MXC grants implicit reads only on enumerated volume roots, so a Dev Drive
    mounted by junction alone is unreadable outside the command's own writable
    roots: a T3 worktree on one such volume cannot read its main checkout's .git
    on another. Each junction found gets an explicit read grant.
    """
    found = []
    skip = {name.lower() for name in EXCLUSIONS} | {'appdata'}

    def walk(path, level):
        try:
            entries = list(os.scandir(path))
        except OSError:
            return
        for entry in entries:
            if entry.name.lower() in skip:
                continue
            try:
                is_junction = entry.is_junction()
            except (AttributeError, OSError):
                is_junction = False
            if is_junction:
                try:
                    target = os.readlink(entry.path)
                except OSError:
                    continue
                if re.search(r'Volume\{[0-9A-Fa-f-]+\}\\?$', target):
                    found.append(entry.path)
                continue
            if level < depth and entry.is_dir(follow_symlinks=False):
                walk(entry.path, level + 1)

    walk(home, 1)
    return sorted(found)


def profile_block(profile_root, network, read_roots=()):
    root = PureWindowsPath(profile_root)
    lines = [
        f'{START} (codex-repatch local-patches/codex_mxc.py; edits here are replaced)',
        f'[permissions.{PROFILE}]',
        'description = "Workspace write on MXC, denying the legacy backend\'s profile credential folders"',
        'extends = ":workspace"',
        '',
        f'[permissions.{PROFILE}.filesystem]',
    ]
    lines += [f'{toml_literal(str(root / name))} = "deny"' for name in EXCLUSIONS]
    lines += [f'{toml_literal(str(PureWindowsPath(path)))} = "read"' for path in read_roots]
    lines += ['', f'[permissions.{PROFILE}.network]', f'enabled = {"true" if network else "false"}', END]
    return lines


def split_block(lines):
    """Return lines with the managed block removed, and where it started."""
    starts = [i for i, line in enumerate(lines) if line.startswith(START)]
    ends = [i for i, line in enumerate(lines) if line.strip() == END]
    if not starts and not ends:
        return lines, None
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        raise StageError('codex-mxc markers are unbalanced')
    return lines[:starts[0]] + lines[ends[0] + 1:], starts[0]


def set_top_level(lines, key, value):
    first_header = next((i for i, line in enumerate(lines) if HEADER.match(line)), len(lines))
    pattern = re.compile(rf'^\s*{re.escape(key)}\s*=')
    entry = f'{key} = "{value}"'
    for i in range(first_header):
        if pattern.match(lines[i]):
            lines[i] = entry
            return lines
    return lines[:first_header] + [entry] + lines[first_header:]


def set_windows_sandbox(lines, value):
    """Set [windows] sandbox; return (lines, found) where found is False without [windows]."""
    entry = f'sandbox = "{value}"'
    for i, line in enumerate(lines):
        match = HEADER.match(line)
        if not match or match.group('key') != 'windows' or line.lstrip().startswith('[['):
            continue
        end = next((j for j in range(i + 1, len(lines)) if HEADER.match(lines[j])), len(lines))
        for j in range(i + 1, end):
            if re.match(r'^\s*sandbox\s*=', lines[j]):
                lines[j] = entry
                return lines, True
        return lines[:i + 1] + [entry] + lines[i + 1:], True
    return lines, False


def settings(parsed):
    return {
        'default_permissions': parsed.get('default_permissions'),
        'sandbox': (parsed.get('windows') or {}).get('sandbox'),
    }


def expected_after(old, target, with_profile):
    """The parsed config `old` should become: only the managed settings change."""
    new = {k: v for k, v in old.items()}
    new['default_permissions'] = target['default_permissions']
    windows = dict(new.get('windows') or {})
    windows['sandbox'] = target['sandbox']
    new['windows'] = windows
    permissions = dict(new.get('permissions') or {})
    permissions.pop(PROFILE, None)
    if with_profile is not None:
        permissions[PROFILE] = with_profile
    if permissions:
        new['permissions'] = permissions
    else:
        new.pop('permissions', None)
    return new


def render(text, mode, profile_root, read_roots=()):
    try:
        old = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise StageError(f'config.toml does not parse ({error})') from None
    newline = '\r\n' if '\r\n' in text else '\n'
    trailing = text.endswith(('\n', '\r\n'))
    lines, _ = split_block(text.splitlines())
    target = STAGED if mode == 'stage' else LEGACY
    lines = set_top_level(lines, 'default_permissions', target['default_permissions'])
    lines, has_windows = set_windows_sandbox(lines, target['sandbox'])
    block = []
    if mode == 'stage':
        network = bool((old.get('sandbox_workspace_write') or {}).get('network_access', False))
        block = profile_block(profile_root, network, read_roots)
        if not has_windows:
            block = block[:-1] + ['', '[windows]', f'sandbox = "{target["sandbox"]}"', END]
    elif not has_windows:
        block = []
    while lines and not lines[-1].strip():
        lines.pop()
    if block:
        lines += [''] + block
    result = newline.join(lines) + (newline if trailing or block else '')
    parsed = tomllib.loads(result)
    profile = parsed.get('permissions', {}).get(PROFILE) if mode == 'stage' else None
    expected = expected_after(old, target, profile)
    if mode == 'rollback' and not has_windows:
        expected['windows'].pop('sandbox')
        if not expected['windows']:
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


def write_atomic(config, text, before):
    if config.is_symlink():
        raise StageError('config.toml is a link; left unchanged')
    with tempfile.NamedTemporaryFile('w', encoding='utf-8', newline='', dir=config.parent,
                                     prefix='.config.toml.', delete=False) as handle:
        handle.write(text)
        temp = Path(handle.name)
    if config.stat().st_mtime_ns != before:
        temp.unlink()
        raise StageError('config.toml changed while planning; run again')
    os.replace(temp, config)


def run(mode, home, skip=DEFAULT_SKIP):
    homes = [path for path in codex_homes(home)
             if not any(fnmatch.fnmatch(path.name, pattern) for pattern in skip)]
    if not homes:
        print(f'no Codex homes under {home}')
        return 1
    read_roots = mounted_read_roots(home) if os.name == 'nt' else []
    failed = 0
    for path in homes:
        config = path / 'config.toml'
        label = path.name
        before = config.stat().st_mtime_ns
        text = config.read_text(encoding='utf-8')
        try:
            current = settings(tomllib.loads(text))
            if mode == 'check':
                staged = render(text, 'stage', home, read_roots) == text
                print(f'{label}: {"on MXC" if staged else "not staged"} '
                      f'(default_permissions={current["default_permissions"]}, sandbox={current["sandbox"]})')
                failed += not staged
                continue
            new = render(text, mode, home, read_roots)
            if new == text:
                print(f'{label}: already {DONE[mode]}')
                continue
            backup = config.with_name('config.toml.pre-mxc')
            if mode == 'stage' and not backup.exists():
                backup.write_text(text, encoding='utf-8', newline='')
            write_atomic(config, new, before)
            print(f'{label}: {DONE[mode]}')
        except StageError as error:
            print(f'{label}: {error}')
            failed += 1
    return 1 if failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('mode', choices=('stage', 'check', 'rollback'))
    parser.add_argument('--home', default=str(Path.home()))
    parser.add_argument('--all', action='store_true',
                        help=f'include the homes skipped by default ({", ".join(DEFAULT_SKIP)})')
    args = parser.parse_args(argv)
    return run(args.mode, args.home, () if args.all else DEFAULT_SKIP)


if __name__ == '__main__':
    sys.exit(main())
