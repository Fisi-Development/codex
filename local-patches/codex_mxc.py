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
(with its Includes) names in a path directive. `--deny PATH` adds more; the
block records those, so a later plain `stage` keeps them.

MXC reads only drive-letter volumes implicitly (mxc-sandbox windows.rs,
GetLogicalDrives). A volume mounted on a folder alone, such as a Dev Drive at
~/git, is unreadable outside the command's writable roots, so a worktree on one
such volume cannot read its main checkout's .git on another. The profile grants
read on the folder mount points the volume API reports inside the user profile,
leaving out AppData and anything denied. Run `stage` again
after mounting one; `check` reports the home as not staged until then.

That grant does not survive a client that sends each turn a legacy sandbox mode,
as T3 Code does for every sandboxed Codex turn (pingdotgg/t3code#20266): Codex
then rebuilds the allow rules and keeps only the denies. So `stage` also gives
each read-granted mount folder a drive-letter alias (what `subst` makes), which
puts it in GetLogicalDrives and so in MXC's implicit volume read whatever the
turn's allow rules. It defines the alias in the current logon session and adds a
per-user Run entry (`codex-mxc-alias-<letter>`, a headless `subst`) that defines
it again at each logon. Aliases belong to one logon session, so run `stage` and
`rollback` from the interactive session T3 runs in: from session 0 (SSH) they
leave aliases and their entries alone and exit 1, and `check` there checks only
the entries. The aliases come only from homes `check` passes and reach only
folders the profile already grants read; the denies are on the profile's own
volume and stay as they are. `check` fails when an alias's entry is missing, not
live, taken by another device, or no longer granted; `rollback` removes only the
entries (exact name and command) and live aliases it made, keeping an entry
whose alias it could not remove. From session 0 it rolls nothing back. A copy
live in another interactive logon ends when that logon does, since its entry
is gone. The aliases are reachable only by policies with a `:root` read entry
(mxc-sandbox policy.rs materialize_volume_roots), which already mean
whole-disk read; restricted read policies never see them.

Network and filesystem stay as they were: the profile is offered only for a home
whose effective selection it reproduces, the built-in workspace profile, either
named (`default_permissions = ":workspace"`, network restricted) or implied by
`sandbox_mode = "workspace-write"` (network from
`[sandbox_workspace_write].network_access`, with no extra writable roots or tmp
exclusions), and only on the legacy Windows sandbox (without it Codex downgrades
workspace-write to read-only). Anything else is refused, as is
`[windows] allow_mxc = false` or a file mixing CRLF and LF.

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
# T3 Code sends each sandboxed turn a legacy sandbox mode (pingdotgg/t3code#20266;
# #48999 was closed as its duplicate). Codex keeps the session's deny entries
# through that override (from_legacy_sandbox_policy_preserving_deny_entries), so
# the credential denies hold in T3 turns, but it rebuilds the allow rules and the
# mount-point read grants do not reach them. The drive-letter aliases below make
# those folders implicit-read volumes, so git in a T3 worktree on one letterless
# Dev Drive can still read its main checkout's .git on another.
DEFAULT_SKIP = ()
ALIAS_PREFIX = 'codex-mxc-alias-'
ALIAS_LETTERS = 'ZYXWVUTSRQPONMLKJIH'  # chosen from the top, away from removable drives
ALIAS_COMMAND = r'C:\Windows\System32\conhost.exe --headless C:\Windows\System32\subst.exe {letter}: {folder}'
RUN_COMMAND_LIMIT = 260  # Run and RunOnce command lines: at most 260 characters (UTF-16 units)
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


def inside(path, folder):
    """Whether `path` is `folder` or below it, compared by path component, case-insensitively."""
    path = [part.lower() for part in PureWindowsPath(path).parts]
    folder = [part.lower() for part in PureWindowsPath(folder).parts]
    return path[:len(folder)] == folder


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


# _ssh_words, _ssh_args and _profile_path port words, directive and
# profile_path_arg from ssh_config_dependencies.rs (rust-v0.174.0) line for line.
def _ssh_words(line):
    out, word, quote, i = [], '', None, 0
    while i < len(line):
        ch = line[i]
        nxt = line[i + 1] if i + 1 < len(line) else None
        if ch == '#' and quote is None:
            break
        if ch in '\'"' and quote == ch:
            quote = None
        elif ch in '\'"' and quote is None:
            quote = ch
        elif ch == '\\':
            if nxt is not None and (nxt in '\'"\\' or (quote is None and nxt == ' ')):
                word += nxt
                i += 1
            else:
                word += ch
        elif ch.isspace() and quote is None:
            if word:
                out.append(word)
                word = ''
        else:
            word += ch
        i += 1
    if word:
        out.append(word)
    return out


def _ssh_args(line):
    words = _ssh_words(line)
    if not words:
        return None, []
    key, sep, value = words[0].partition('=')
    if sep and key:
        return key.lower(), ([value] if value else []) + words[1:]
    args = words[1:]
    if args and args[0].startswith('='):
        args[0] = args[0][1:]
    return words[0].lower(), [arg for arg in args if arg]


def _profile_path(arg, profile, base=None):
    if arg.lower() == 'none':
        return None
    if arg in ('~', '%d', '${HOME}'):
        return Path(profile)
    for prefix in ('~/', '~\\', '%d/', '%d\\', '${HOME}/', '${HOME}\\'):
        if arg.startswith(prefix):
            return Path(profile) / arg[len(prefix):]
    path = Path(arg)
    if path.is_absolute():
        return path
    return base / path if base is not None else None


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

    found.add(ssh / 'config')  # upstream always lists ~/.ssh/config itself
    visit(ssh / 'config', 0)
    def canonical(path):
        # Resolve the deepest existing ancestor, so a dependency that does not exist yet
        # still compares through the same junctions as the profile.
        path = Path(os.path.normpath(path))
        missing = []
        while not path.exists() and path.parent != path:
            missing.append(path.name)
            path = path.parent
        return Path(os.path.realpath(path)).joinpath(*reversed(missing))

    # Take the profile child from the spelled path and from the resolved one and keep
    # both: a child that is itself a link out of the profile still gets its deny.
    profiles = {Path(os.path.normpath(profile)), canonical(profile)}
    children = set()
    for path in found:
        for spelled in {Path(os.path.normpath(path)), canonical(path)}:
            for root in profiles:
                try:
                    relative = spelled.relative_to(root)
                except ValueError:
                    continue
                if relative.parts:
                    children.add(relative.parts[0])
    return sorted(children, key=str.lower)


def read_grants(profile_root, read_roots, deny_paths):
    """The mount folders the profile grants read: inside the profile, not it, not AppData, not denied."""
    root = PureWindowsPath(exact_path(profile_root))
    return [exact_path(p) for p in read_roots
            if inside(p, root) and not inside(root, p) and not inside(p, root / 'AppData')
            and not any(inside(p, d) for d in deny_paths)]


def profile_block(original, profile_root, network, denies=(), read_roots=()):
    root = PureWindowsPath(exact_path(profile_root))
    deny_paths, seen = [], set()
    for path in [str(root / name) for name in EXCLUSIONS] + [exact_path(p) for p in denies]:
        if path.lower() not in seen:
            seen.add(path.lower())
            deny_paths.append(path)
    reads = read_grants(profile_root, read_roots, deny_paths)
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


def block_is_ours(block):
    """Whether the parsed text between the markers has exactly the shape profile_block writes."""
    windows = block.get('windows', {'sandbox': 'mxc'})
    profile = block.get('permissions', {}).get(PROFILE)
    return (set(block) <= {'permissions', 'windows'} and set(block.get('permissions', {})) == {PROFILE}
            and windows == {'sandbox': 'mxc'} and isinstance(profile, dict)
            and set(profile) == {'description', 'extends', 'filesystem', 'network'}
            and isinstance(profile['description'], str) and profile['extends'] == ':workspace'
            and isinstance(profile['filesystem'], dict)
            and all(isinstance(v, str) and v in ('deny', 'read') for v in profile['filesystem'].values())
            and isinstance(profile['network'], dict) and set(profile['network']) == {'enabled'}
            and isinstance(profile['network']['enabled'], bool))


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
        raise StageError('codex-mxc block from an older codex_mxc.py records no original settings; '
                         'restore config.toml.pre-mxc by hand, then stage again')
    original = json.loads(match.group(1))
    try:
        block = tomllib.loads('\n'.join(lines[starts[0] + 1:ends[0]]))
    except tomllib.TOMLDecodeError as error:
        raise StageError(f'codex-mxc block does not parse on its own ({error}); left unchanged') from None
    # Only what this script writes may sit between the markers: anything else means a
    # marker moved, and removing the block would delete the user's settings.
    if not block_is_ours(block):
        raise StageError('codex-mxc block holds settings this script did not write; left unchanged')
    filesystem = block['permissions'][PROFILE]['filesystem']
    kept = sorted(path for path, access in filesystem.items() if access == 'deny')
    original = {**original, 'deny': sorted(set(original.get('deny', [])) | set(kept))}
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


def network_for(parsed, original):
    """Network access of the selection the profile replaces; StageError when it cannot reproduce it.

    `parsed` is the config without the managed block; `original` holds the replaced
    default_permissions and [windows] sandbox.
    """
    windows = parsed.get('windows')
    if isinstance(windows, dict) and windows.get('allow_mxc') is False:
        raise StageError('[windows] allow_mxc = false forbids MXC')
    if original.get('sandbox') not in ('elevated', 'unelevated'):
        # Without a legacy Windows sandbox Codex downgrades workspace-write to read-only
        # (config_toml.rs effective_sandbox_mode); the profile would widen it.
        raise StageError(f'[windows] sandbox={original.get("sandbox")!r}: only a home on the legacy '
                         'sandbox (elevated or unelevated) is migrated')
    selection = original.get('default_permissions')
    if selection == ':workspace':
        return False  # named built-in profile: [sandbox_workspace_write] does not apply
    if selection is None and parsed.get('sandbox_mode') == 'workspace-write':
        legacy = parsed.get('sandbox_workspace_write') or {}
        if legacy.get('writable_roots') or legacy.get('exclude_tmpdir_env_var') or legacy.get('exclude_slash_tmp'):
            raise StageError('[sandbox_workspace_write] has writable roots or tmp exclusions the profile does not carry')
        return bool(legacy.get('network_access', False))
    raise StageError(f'default_permissions={selection!r}, sandbox_mode={parsed.get("sandbox_mode")!r}: '
                     'only the built-in workspace selection is migrated')


def without_empty_windows(parsed):
    if parsed.get('windows') == {}:
        parsed = dict(parsed)
        parsed.pop('windows')
    return parsed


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


def render(text, mode, profile_root, denies=(), read_roots=(), extra_denies=()):
    """The config text after `mode` ('stage' or 'rollback'); StageError when it cannot be done safely.

    `denies` are explicit --deny paths, recorded in the block so a later stage keeps them;
    `extra_denies` are derived each run (ssh-config dependencies) and not recorded.
    """
    if text.startswith('\ufeff'):
        raise StageError('config.toml starts with a byte order mark; left unchanged')
    try:
        old = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise StageError(f'config.toml does not parse ({error})') from None
    if 'windows' in old and not isinstance(old['windows'], dict):
        raise StageError('windows is not a table')
    if '\r\n' in text and re.search(r'(?<!\r)\n', text):
        raise StageError('config.toml mixes CRLF and LF line endings; left unchanged')
    newline = '\r\n' if '\r\n' in text else '\n'
    lines, original = split_block(text.split(newline))
    try:
        rest = tomllib.loads(newline.join(lines))  # the config without the managed block
    except tomllib.TOMLDecodeError as error:
        raise StageError(f'config.toml without the codex-mxc block does not parse ({error})') from None
    if mode == 'rollback':
        if original is None:
            raise StageError('not staged by codex_mxc.py; left unchanged')
        target = {'default_permissions': original.get('default_permissions'),
                  'sandbox': original.get('sandbox')}
    else:
        if original is None:
            original = settings(rest)
        # Record every deny beyond the fixed exclusions (explicit, ssh-derived and any
        # already in the block), so no later stage can drop one.
        root = PureWindowsPath(exact_path(profile_root))
        fixed = {str(root / name).lower() for name in EXCLUSIONS}
        wanted = set(original.get('deny', [])) | {exact_path(d) for d in list(denies) + list(extra_denies)}
        original = {**original, 'deny': sorted(d for d in wanted if d.lower() not in fixed)}
        network = network_for(rest, original)
        target = STAGED
    lines = set_top_level(lines, 'default_permissions', target['default_permissions'])
    lines, has_windows = set_windows_sandbox(lines, target['sandbox'])
    if 'windows' in rest and not has_windows:
        raise StageError('[windows] is not a plain table header in config.toml; left unchanged')
    block = []
    if mode == 'stage':
        block = profile_block(original, profile_root, network,
                              original['deny'], read_roots)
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
    expected = expected_after(rest, target, profile)
    if without_empty_windows(parsed) != without_empty_windows(expected):
        raise StageError('rewrite changed settings outside the managed ones; left unchanged')
    return result


class WindowsAliases:
    """Drive-letter aliases (DOS devices, as subst makes) and their per-user Run entries."""
    RUN_KEY = r'Software\Microsoft\Windows\CurrentVersion\Run'
    DDD_RAW_TARGET_PATH, DDD_REMOVE_DEFINITION, DDD_EXACT_MATCH_ON_REMOVE = 1, 2, 4
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER = 2, 122

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.ctypes = ctypes
        self.wintypes = wintypes
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.kernel.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        self.kernel.DefineDosDeviceW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR]
        self.kernel.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]

    def interactive(self):
        """Whether this process runs in a logon session with a desktop (not session 0, where sshd runs)."""
        session = self.wintypes.DWORD(0)
        if not self.kernel.ProcessIdToSessionId(self.kernel.GetCurrentProcessId(), self.ctypes.byref(session)):
            raise OSError(self.ctypes.get_last_error(), 'ProcessIdToSessionId failed')
        return session.value != 0

    def drive_mask(self):
        mask = self.kernel.GetLogicalDrives()
        if not mask:
            raise OSError(self.ctypes.get_last_error(), 'GetLogicalDrives failed')
        return mask

    def targets(self, letter):
        """Every mapping of `letter:` in this logon session, the active one first; [] when undefined."""
        size = 1024
        while size <= 1 << 20:
            buffer = self.ctypes.create_unicode_buffer(size)
            length = self.kernel.QueryDosDeviceW(f'{letter}:', buffer, size)
            if length:
                text = self.ctypes.wstring_at(self.ctypes.addressof(buffer), length)
                return [target for target in text.split('\0') if target]
            error = self.ctypes.get_last_error()
            if error == self.ERROR_FILE_NOT_FOUND:
                return []
            if error != self.ERROR_INSUFFICIENT_BUFFER:
                raise OSError(error, f'QueryDosDevice {letter}: failed')
            size *= 4
        raise OSError(self.ERROR_INSUFFICIENT_BUFFER, f'QueryDosDevice {letter}: target too long')

    def define(self, letter, folder):
        if not self.kernel.DefineDosDeviceW(0, f'{letter}:', folder):
            raise OSError(self.ctypes.get_last_error(), f'DefineDosDevice {letter}: failed')

    def remove(self, letter, folder):
        flags = self.DDD_RAW_TARGET_PATH | self.DDD_REMOVE_DEFINITION | self.DDD_EXACT_MATCH_ON_REMOVE
        if not self.kernel.DefineDosDeviceW(flags, f'{letter}:', '\\??\\' + folder):
            raise OSError(self.ctypes.get_last_error(), f'removing {letter}: failed')

    def run_values(self):
        import winreg
        values = {}
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.RUN_KEY) as key:
                index = 0
                while True:
                    try:
                        name, data, _ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    values[name] = data
                    index += 1
        except FileNotFoundError:
            pass
        return values

    def set_run(self, name, data):
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.RUN_KEY) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, data)

    def delete_run(self, name):
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)


def alias_command(letter, folder):
    """The Run entry data that defines `letter:` for `folder` at logon, with no console window."""
    target = f'"{folder}"' if ' ' in folder else folder
    return ALIAS_COMMAND.format(letter=letter, folder=target)


def owned_folder(name, data):
    """The folder a Run value aliases when this script wrote it (exact name and command), else None."""
    if not (name.startswith(ALIAS_PREFIX) and len(name) == len(ALIAS_PREFIX) + 1
            and name[-1] in ALIAS_LETTERS and isinstance(data, str)):
        return None
    head = alias_command(name[-1], '')
    if not data.startswith(head):
        return None
    folder = data[len(head):]
    if folder.startswith('"') and folder.endswith('"') and len(folder) > 1:
        folder = folder[1:-1]
    # Only one absolute folder path: never a switch such as /d, never a quote inside.
    if not folder or '"' in folder or not PureWindowsPath(folder).is_absolute() \
            or PureWindowsPath(folder).drive.startswith('\\\\'):
        return None
    return folder if alias_command(name[-1], folder) == data else None


def scan_aliases(api):
    """({letter: folder} this script owns, letters any other codex-mxc-alias-* value names)."""
    ours, reserved = {}, set()
    for name, data in api.run_values().items():
        if not name.lower().startswith(ALIAS_PREFIX):
            continue
        folder = owned_folder(name, data)
        if folder is None:
            reserved.add(name[len(ALIAS_PREFIX):].upper())
        else:
            ours[name[-1]] = folder
    return ours, reserved


def nt_target(folder):
    return ('\\??\\' + folder).lower()


def mapped(api, letter, folder):
    """Whether `folder` is among the mappings of `letter:` (active or stacked under another)."""
    return nt_target(folder) in (target.lower() for target in api.targets(letter))


def active(api, letter, folder):
    """Whether `letter:` currently resolves to `folder`."""
    targets = api.targets(letter)
    return bool(targets) and targets[0].lower() == nt_target(folder)


def command_units(data):
    """Length in UTF-16 code units, as the Run key limit counts it."""
    return len(data.encode('utf-16-le')) // 2


def drop_alias(api, letter, folder):
    """Remove this script's mapping (exactly, wherever it is stacked), then its Run entry.

    Returns whether a mapping was removed here. The entry stays when the removal fails.
    """
    removed = False
    for _ in range(8):  # DefineDosDevice stacks mappings, so one folder can sit there more than once
        if not mapped(api, letter, folder):
            break
        api.remove(letter, folder)
        removed = True
    else:
        raise OSError(0, f'{letter}: still maps {folder} after removing it')
    api.delete_run(ALIAS_PREFIX + letter)
    return removed


def dropped_line(letter, folder, removed, why=''):
    if removed:
        return f'alias {letter}: -> {folder} removed{why}'
    return (f'alias {letter}: -> {folder} logon entry removed{why}; it was not live in this session '
            '(a copy live in another logon ends when that logon ends)')


def free_letter(api, used, mask):
    return next((c for c in ALIAS_LETTERS if c not in used
                 and not mask & (1 << (ord(c) - ord('A'))) and not api.targets(c)), None)


def place_alias(api, folder, letter):
    """Publish `letter:` for `folder`: the Run entry, then the mapping; undo the entry if the define fails.

    Returns an error line, or None when the alias is in place.
    """
    name, data = ALIAS_PREFIX + letter, alias_command(letter, folder)
    if command_units(data) > RUN_COMMAND_LIMIT:
        return f'alias missing for {folder}: its logon command passes {RUN_COMMAND_LIMIT} characters'
    existed = api.run_values().get(name) == data
    if not existed:
        api.set_run(name, data)  # the record first, so a crash after the define leaves a cleanup record
    if not active(api, letter, folder):
        try:
            api.define(letter, folder)
        except OSError as error:
            if not existed and not mapped(api, letter, folder):
                api.delete_run(name)  # nothing of ours is live: take back the entry this run wrote
            return f'alias for {folder}: {error}'
    return None


def sync_aliases(mode, folders, api):
    """Make, check or remove the aliases for `folders`; return (output lines, ok)."""
    ours, reserved = scan_aliases(api)
    interactive = api.interactive()
    lines, ok = [], True
    if mode == 'rollback':
        if not interactive and ours:
            return ([f'aliases: {len(ours)} logon entries left in place; run rollback from the '
                     'interactive session (this is session 0, which cannot see its aliases)'], False)
        for letter, folder in sorted(ours.items()):
            try:
                lines.append(dropped_line(letter, folder, drop_alias(api, letter, folder)))
            except OSError as error:
                lines.append(f'alias {letter}: -> {folder} not removed ({error}); its logon entry is kept')
                ok = False
        return lines, ok
    wanted = {folder.lower(): folder for folder in folders}
    # One letter serves each folder; a failed move can leave a second owned entry for it.
    by_folder = {}
    for letter, folder in sorted(ours.items()):
        key = folder.lower()
        if key in wanted and (key not in by_folder or (
                interactive and active(api, letter, folder) and not active(api, by_folder[key], folder))):
            by_folder[key] = letter
    extras = sorted((letter, folder) for letter, folder in ours.items()
                    if folder.lower() in wanted and by_folder[folder.lower()] != letter)
    if mode == 'check':
        for key, folder in sorted(wanted.items()):
            letter = by_folder.get(key)
            if letter is None:
                lines.append(f'alias missing for {folder}: sandboxed T3 turns cannot read it; '
                             'run codex_mxc.py stage from the interactive session')
                ok = False
            elif not interactive:
                lines.append(f'alias {letter}: -> {folder} (logon entry; live state not visible from session 0)')
            elif active(api, letter, folder):
                lines.append(f'alias {letter}: -> {folder} (logon entry, live)')
            else:
                targets = api.targets(letter)
                lines.append(f'alias {letter}: -> {folder} ' + (
                    f'collides with {targets[0]}' if targets else 'is not live') + '; run codex_mxc.py stage')
                ok = False
        for letter, folder in sorted(ours.items()):
            if folder.lower() not in wanted:
                lines.append(f'alias {letter}: -> {folder} is no longer granted; run codex_mxc.py stage')
                ok = False
        for letter, folder in extras:
            lines.append(f'alias {letter}: -> {folder} is a leftover second entry; run codex_mxc.py stage')
            ok = False
        return lines, ok
    if not interactive:
        return (['aliases: not changed; run stage from the interactive session T3 runs in '
                 '(this is session 0, whose aliases T3 cannot see)'], False)
    mask = api.drive_mask()
    for letter, folder in sorted(ours.items()):
        if folder.lower() in wanted:
            continue
        try:
            lines.append(dropped_line(letter, folder, drop_alias(api, letter, folder), ' (no longer granted)'))
        except OSError as error:
            lines.append(f'alias {letter}: -> {folder} not removed ({error}); its logon entry is kept')
            ok = False
    used = set(reserved) | {letter for letter, folder in ours.items() if folder.lower() in wanted}
    placed = set()
    for key, folder in sorted(wanted.items()):
        try:
            old = by_folder.get(key)
            if old is not None and (not api.targets(old) or active(api, old, folder)):
                error = place_alias(api, folder, old)
            else:
                letter = free_letter(api, used, mask)
                if letter is None:
                    error = f'alias missing for {folder}: no free drive letter'
                else:
                    used.add(letter)
                    if old is not None:
                        lines.append(f'alias {old}: for {folder} is taken by {api.targets(old)[0]}; '
                                     f'moving it to {letter}:')
                    error = place_alias(api, folder, letter)
                    if error is None and old is not None:
                        try:
                            drop_alias(api, old, folder)  # only once the new alias works
                        except OSError as drop_error:
                            lines.append(f'alias {old}: -> {folder} not removed ({drop_error}); '
                                         'its logon entry is kept and the next stage retries it')
                            ok = False
                        old = letter
                    elif error is None:
                        old = letter
            if error is None:
                placed.add(key)
                lines.append(f'alias {old}: -> {folder} (logon entry, live)')
            else:
                lines.append(error)
                ok = False
        except OSError as error:
            lines.append(f'alias for {folder}: {error}')
            ok = False
    for letter, folder in extras:  # retried on every stage until it succeeds
        if folder.lower() not in placed:
            continue
        try:
            lines.append(dropped_line(letter, folder, drop_alias(api, letter, folder), ' (leftover entry)'))
        except OSError as error:
            lines.append(f'alias {letter}: -> {folder} not removed ({error}); its logon entry is kept')
            ok = False
    return lines, ok


def profile_reads(text):
    """The read grants of the workspace-mxc profile in a config's text."""
    filesystem = tomllib.loads(text).get('permissions', {}).get(PROFILE, {}).get('filesystem', {})
    return [folder for folder, access in filesystem.items() if access == 'read']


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


def run(mode, home, skip=DEFAULT_SKIP, denies=(), profile_root=None, read_roots=None, aliases=None):
    """`aliases` is the drive-letter seam: WindowsAliases on Windows, a fake in tests, else skipped."""
    if aliases is None and os.name == 'nt':
        aliases = WindowsAliases()
    if mode == 'rollback' and aliases is not None:
        try:
            stranded = not aliases.interactive() and scan_aliases(aliases)[0]
        except Exception as error:  # noqa: BLE001 - cannot tell: do not half-roll back
            print(f'drive-letter aliases: {error}; nothing rolled back')
            return 1
        if stranded:
            # Restoring the homes here would leave aliases only the interactive session can remove.
            print('nothing rolled back: run rollback from the interactive session T3 runs in '
                  '(this is session 0, which cannot see the drive-letter aliases)')
            return 1
    failed, grants = run_homes(mode, home, skip, denies, profile_root, read_roots)
    if aliases is None or (failed is None and mode != 'rollback'):
        return 1 if failed is None else failed
    try:
        lines, ok = sync_aliases(mode, grants, aliases)
    except Exception as error:  # noqa: BLE001 - report it; the homes are already handled
        lines, ok = [f'drive-letter aliases: {error}'], False
    for line in lines:
        print(line)
    return 1 if failed is None or failed or not ok else 0


def run_homes(mode, home, skip, denies, profile_root, read_roots):
    """Stage, check or roll back each home.

    Returns (exit code or None when there is nothing to do, read grants). The grants come only
    from homes that are staged and current after this run, the ones `check` passes.
    """
    homes = [path for path in codex_homes(home)
             if not any(fnmatch.fnmatch(path.name, pattern) for pattern in skip)]
    if not homes:
        print(f'no Codex homes under {home}')
        return None, []
    if profile_root is None:
        profile_root = os.environ.get('USERPROFILE') or str(Path.home())
    try:
        if read_roots is None:
            read_roots = volume_mount_folders() if os.name == 'nt' else []
        derived = [str(PureWindowsPath(profile_root) / child)
                   for child in ssh_dependency_children(profile_root)]
    except Exception as error:  # noqa: BLE001 - report and stop rather than stage partial denies
        print(f'cannot list mount points or ssh config dependencies: {error}')
        return None, []
    failed, grants = 0, {}
    for path in homes:
        config = path / 'config.toml'
        label = path.name
        try:
            before = config.stat().st_mtime_ns
            text = read_exact(config)
            if mode == 'check':
                current = settings(tomllib.loads(text))
                staged = render(text, 'stage', profile_root, denies, read_roots, derived) == text
                print(f'{label}: {"on MXC" if staged else "not staged"} '
                      f'(default_permissions={current["default_permissions"]}, sandbox={current["sandbox"]})')
                failed += not staged
                if staged:
                    grants.update((folder.lower(), folder) for folder in profile_reads(text))
                continue
            new = render(text, mode, profile_root, denies, read_roots, derived)
            if new == text:
                print(f'{label}: already {DONE[mode]}')
            else:
                backup = config.with_name('config.toml.pre-mxc')
                if mode == 'stage' and not any(line.startswith(START) for line in text.splitlines()):
                    write_atomic(backup, text)  # refreshed while unstaged, so it is the latest original
                write_atomic(config, new, before)
                print(f'{label}: {DONE[mode]}')
            if mode == 'stage':
                grants.update((folder.lower(), folder) for folder in profile_reads(new))
        except Exception as error:  # noqa: BLE001 - one home's failure must not stop the others
            print(f'{label}: {error}')
            failed += 1
    return (1 if failed else 0), list(grants.values())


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
