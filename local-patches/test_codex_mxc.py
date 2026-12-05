"""Tests for codex_mxc.py: python -m unittest local-patches/test_codex_mxc.py"""
import io
import re
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import codex_mxc  # noqa: E402

HOME = r'C:\Users\someone'
NAMED = '''model = "gpt"
default_permissions = ":workspace"
sandbox_mode = "workspace-write"

[mcp_servers.lore]
command = "lore"

[windows]
sandbox = "elevated"

[projects.'c:\\users\\someone\\git\\x']
trust_level = "trusted"

[sandbox_workspace_write]
network_access = true

# shared-authorization-policy:start
[auto_review]
extra_policy = "# policy [windows]\\nsandbox = nope"
# shared-authorization-policy:end
'''
IMPLIED = '''sandbox_mode = "workspace-write"

[windows]
sandbox = "unelevated"

[sandbox_workspace_write]
network_access = true
'''


def stage(text, **kw):
    return codex_mxc.render(text, 'stage', HOME, **kw)


def profile_of(text):
    return tomllib.loads(text)['permissions']['workspace-mxc']


class StageTests(unittest.TestCase):
    def test_stage_selects_mxc_and_denies_the_legacy_exclusions(self):
        new = stage(NAMED)
        parsed = tomllib.loads(new)
        self.assertEqual(parsed['default_permissions'], 'workspace-mxc')
        self.assertEqual(parsed['windows'], {'sandbox': 'mxc'})
        profile = parsed['permissions']['workspace-mxc']
        self.assertEqual(profile['extends'], ':workspace')
        fs = profile['filesystem']
        for name in ('.ssh', '.aws', '.gnupg', '.kube', '.docker', '.config'):
            self.assertEqual(fs[HOME + '\\' + name], 'deny')
        self.assertEqual(len(fs), 12)

    def test_everything_outside_the_managed_settings_survives_byte_for_byte(self):
        new = stage(NAMED)
        kept = [l for l in NAMED.splitlines() if 'elevated' not in l and l != 'default_permissions = ":workspace"']
        before_block = new.split(codex_mxc.START)[0].splitlines()[:-1]
        self.assertEqual([l for l in before_block if l in kept], kept)
        self.assertEqual(new.split(codex_mxc.END)[1], '\n')
        self.assertTrue(new.startswith('model = "gpt"\ndefault_permissions = "workspace-mxc"\n'))

    def test_named_workspace_keeps_network_restricted(self):
        # An explicit default_permissions ignores [sandbox_workspace_write].network_access.
        self.assertEqual(profile_of(stage(NAMED))['network'], {'enabled': False})

    def test_implied_workspace_keeps_its_network_setting(self):
        self.assertEqual(profile_of(stage(IMPLIED))['network'], {'enabled': True})
        off = IMPLIED.replace('network_access = true', 'network_access = false')
        self.assertEqual(profile_of(stage(off))['network'], {'enabled': False})

    def test_selections_the_profile_cannot_reproduce_are_refused(self):
        refused = [
            NAMED.replace(':workspace', ':read-only'),
            NAMED.replace('default_permissions = ":workspace"\n', '').replace('"workspace-write"', '"danger-full-access"'),
            IMPLIED.replace('network_access = true', 'network_access = true\nwritable_roots = ["D:\\\\x"]'),
            IMPLIED.replace('network_access = true', 'exclude_tmpdir_env_var = true'),
            NAMED.replace('sandbox = "elevated"', 'sandbox = "elevated"\nallow_mxc = false'),
        ]
        for text in refused:
            with self.subTest(text=text[:60]), self.assertRaises(codex_mxc.StageError):
                stage(text)

    def test_stage_is_idempotent(self):
        once = stage(NAMED)
        self.assertEqual(stage(once), once)

    def test_ssh_dependency_and_extra_denies_are_added_once(self):
        new = stage(NAMED, denies=[HOME + r'\.keys', HOME + r'\.ssh'])
        fs = profile_of(new)['filesystem']
        self.assertEqual(fs[HOME + r'\.keys'], 'deny')
        self.assertEqual(len(fs), 13)

    def test_mount_folders_get_read_grants_unless_denied(self):
        roots = [HOME + r'\git', HOME + r'\.t3\worktrees', HOME + r'\.ssh\mounted', HOME + r'\.ssh-data',
                 r'D:\archive', HOME + r'\AppData\Local\mount', r'C:\Users\someone2\git']
        new = stage(NAMED, read_roots=roots)
        fs = profile_of(new)['filesystem']
        reads = sorted(k for k, v in fs.items() if v == 'read')
        self.assertEqual(reads, sorted([HOME + r'\git', HOME + r'\.t3\worktrees', HOME + r'\.ssh-data']))
        self.assertEqual(stage(new, read_roots=roots), new)
        self.assertNotEqual(stage(new, read_roots=roots + [HOME + r'\src']), new)

    def test_glob_and_relative_paths_are_refused(self):
        for bad in (r'C:\Users\a[1]', 'relative\\home', r'C:\Users\x*'):
            with self.subTest(bad=bad), self.assertRaises(codex_mxc.StageError):
                codex_mxc.render(NAMED, 'stage', bad)
        with self.assertRaises(codex_mxc.StageError):
            stage(NAMED, denies=[r'C:\Users\someone\.k?ys'])

    def test_a_home_without_the_legacy_sandbox_is_refused(self):
        # Codex downgrades workspace-write to read-only without a legacy Windows sandbox.
        for text in ('default_permissions = ":workspace"\n\n[tui]\nx = 1\n',
                     IMPLIED.replace('[windows]\nsandbox = "unelevated"\n', ''),
                     NAMED.replace('sandbox = "elevated"', 'sandbox = "mxc"')):
            with self.subTest(text=text[:40]), self.assertRaises(codex_mxc.StageError):
                stage(text)

    def test_mixed_line_endings_are_refused(self):
        with self.assertRaises(codex_mxc.StageError):
            stage(NAMED.replace('[windows]\n', '[windows]\r\n'))

    def test_restage_keeps_explicit_denies(self):
        once = stage(NAMED, denies=[HOME + r'\private'])
        again = stage(once, read_roots=[HOME + r'\git'])
        fs = profile_of(again)['filesystem']
        self.assertEqual(fs[HOME + r'\private'], 'deny')
        self.assertEqual(fs[HOME + r'\git'], 'read')
        self.assertEqual(codex_mxc.render(again, 'rollback', HOME), NAMED)

    def test_restage_never_drops_a_deny_already_in_the_block(self):
        once = stage(NAMED, extra_denies=[HOME + r'\.keys'])
        self.assertEqual(profile_of(stage(once))['filesystem'][HOME + r'\.keys'], 'deny')
        # A block written before denies were recorded (round-two format) keeps its denies too.
        older = re.sub(r'"deny": \[[^\]]*\], ', '', once)
        self.assertNotIn('"deny"', older.split('\n')[[l.startswith(codex_mxc.START) for l in older.split('\n')].index(True)])
        self.assertEqual(profile_of(stage(older))['filesystem'][HOME + r'\.keys'], 'deny')

    def test_a_moved_end_marker_is_refused_not_deleting_settings(self):
        staged = stage(NAMED)
        for extra in ('[tui]\nx = 1\n',
                      '[permissions.workspace-mxc.workspace_roots]\n"C:\\\\w" = true\n',
                      '[permissions.workspace-mxc.network.domains]\n"x.example" = "allow"\n'):
            moved = staged.replace(codex_mxc.END + '\n', '') + '\n' + extra + codex_mxc.END + '\n'
            for mode in ('stage', 'rollback'):
                with self.subTest(extra=extra[:30], mode=mode), self.assertRaises(codex_mxc.StageError):
                    codex_mxc.render(moved, mode, HOME)

    def test_the_profile_folder_itself_is_never_granted(self):
        fs = profile_of(stage(NAMED, read_roots=[HOME, HOME + r'\git']))['filesystem']
        self.assertNotIn(HOME, fs)
        self.assertEqual(fs[HOME + r'\git'], 'read')

    def test_unusual_windows_tables_are_refused_not_crashed(self):
        for text in (
            'default_permissions = ":workspace"\nwindows = { sandbox = "elevated" }\n',
            'default_permissions = ":workspace"\n["windows"]\nsandbox = "elevated"\n',
            'default_permissions = ":workspace"\n[[windows]]\nsandbox = "elevated"\n',
            '\ufeff' + NAMED,
        ):
            with self.subTest(text=text[:50]), self.assertRaises(codex_mxc.StageError):
                stage(text)

    def test_header_inside_a_multiline_string_is_not_edited(self):
        text = NAMED.replace('# shared-authorization-policy:end',
                             'note = """\n[windows]\nsandbox = "fake"\n"""\n# shared-authorization-policy:end')
        try:
            new = stage(text)
        except codex_mxc.StageError:
            return  # refusing is acceptable; silently changing the string is not
        self.assertEqual(tomllib.loads(new)['auto_review']['note'], '[windows]\nsandbox = "fake"\n')

    def test_crlf_and_missing_final_newline_are_kept(self):
        crlf = NAMED.replace('\n', '\r\n')
        new = stage(crlf)
        self.assertNotIn('\n', new.replace('\r\n', ''))
        back = codex_mxc.render(new, 'rollback', HOME)
        self.assertEqual(back, crlf)
        bare = NAMED.rstrip('\n')
        self.assertEqual(codex_mxc.render(stage(bare), 'rollback', HOME), bare)

    def test_unbalanced_markers_and_unparseable_configs_refuse(self):
        for text in (NAMED + codex_mxc.START + ' {}\n', '[windows\n'):
            with self.subTest(text=text[-20:]), self.assertRaises(codex_mxc.StageError):
                stage(text)


class RollbackTests(unittest.TestCase):
    def test_rollback_restores_the_recorded_settings_exactly(self):
        for text in (NAMED, IMPLIED, 'default_permissions = ":workspace"\n\n[windows]\nsandbox = "unelevated"\n'):
            with self.subTest(text=text[:40]):
                self.assertEqual(codex_mxc.render(stage(text), 'rollback', HOME), text)

    def test_rollback_refuses_a_home_it_did_not_stage(self):
        read_only = NAMED.replace(':workspace', ':read-only').replace('elevated', 'unelevated')
        with self.assertRaises(codex_mxc.StageError):
            codex_mxc.render(read_only, 'rollback', HOME)


class SshDependencyTests(unittest.TestCase):
    def test_profile_folders_named_by_ssh_config_and_includes(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            (profile / '.ssh' / 'conf.d').mkdir(parents=True)
            (profile / '.ssh' / 'config').write_text(
                'Host x\n  IdentityFile ~/.keys/id_x\n  UserKnownHostsFile "%d/.known/hosts"\n'
                'Include conf.d/*\n# IdentityFile ~/.commented/id\nIdentityFile none\n')
            (profile / '.ssh' / 'conf.d' / 'extra').write_text('CertificateFile=~/certs/c.pub\n')
            self.assertEqual(codex_mxc.ssh_dependency_children(profile), ['.keys', '.known', '.ssh', 'certs'])

    def test_quoted_and_home_variable_paths_like_upstream(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            (profile / '.ssh').mkdir()
            (profile / '.ssh' / 'config').write_text(
                "Host d\n  IdentityFile '~/.quoted/quoted key'\n  UserKnownHostsFile ${HOME}/ssh-keys/known\n"
                "  IdentityAgent=%d/.agent/socket\n  ControlPath ~/.control/%h-%p # trailing comment\n")
            self.assertEqual(codex_mxc.ssh_dependency_children(profile),
                             ['.agent', '.control', '.quoted', '.ssh', 'ssh-keys'])

    def test_dot_dot_paths_resolve_to_the_real_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            (profile / '.ssh').mkdir()
            (profile / '.ssh' / 'config').write_text('IdentityFile "${HOME}/.ssh/../.keys/example"\n')
            self.assertEqual(codex_mxc.ssh_dependency_children(profile), ['.keys', '.ssh'])

    def test_missing_dependency_through_a_linked_profile_is_still_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / 'real'
            (real / '.ssh').mkdir(parents=True)
            alias = Path(tmp) / 'alias'
            alias.symlink_to(real, target_is_directory=True)
            (real / '.ssh' / 'config').write_text(f'IdentityFile {alias}/.keys/not-created-yet\n')
            self.assertEqual(codex_mxc.ssh_dependency_children(alias), ['.keys', '.ssh'])

    def test_a_child_linked_outside_the_profile_keeps_its_deny(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile, outside = Path(tmp) / 'profile', Path(tmp) / 'outside'
            (profile / '.ssh').mkdir(parents=True)
            outside.mkdir()
            (profile / '.keys').symlink_to(outside, target_is_directory=True)
            (profile / '.ssh' / 'config').write_text('IdentityFile ~/.keys/not-created-yet\n')
            self.assertEqual(codex_mxc.ssh_dependency_children(profile), ['.keys', '.ssh'])

    def test_no_ssh_config_means_only_the_ssh_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(codex_mxc.ssh_dependency_children(tmp), ['.ssh'])


class RunTests(unittest.TestCase):
    def make_homes(self, tmp, text=NAMED):
        for name in ('.codex', '.codex-hub-personal', '.codexbar'):
            (Path(tmp) / name).mkdir()
            with open(Path(tmp) / name / 'config.toml', 'w', newline='') as handle:
                handle.write(text)
        (Path(tmp) / '.codex-empty').mkdir()

    def run_quiet(self, *args, **kw):
        with redirect_stdout(io.StringIO()) as out:
            code = codex_mxc.run(*args, profile_root=HOME, read_roots=[], **kw)
        return code, out.getvalue()

    def test_stage_check_rollback_over_every_codex_home(self):
        crlf = NAMED.replace('\n', '\r\n')
        with tempfile.TemporaryDirectory() as tmp:
            self.make_homes(tmp, crlf)
            self.assertEqual(self.run_quiet('check', tmp, ())[0], 1)
            self.assertEqual(self.run_quiet('stage', tmp, ())[0], 0)
            self.assertEqual(self.run_quiet('check', tmp, ())[0], 0)
            for name in ('.codex', '.codex-hub-personal'):
                config = Path(tmp) / name / 'config.toml'
                self.assertEqual(tomllib.loads(config.read_text())['windows']['sandbox'], 'mxc')
                self.assertEqual(config.with_name('config.toml.pre-mxc').read_bytes(), crlf.encode())
            self.assertEqual((Path(tmp) / '.codexbar' / 'config.toml').read_bytes(), crlf.encode())
            self.assertEqual(self.run_quiet('rollback', tmp, ())[0], 0)
            for name in ('.codex', '.codex-hub-personal'):
                self.assertEqual((Path(tmp) / name / 'config.toml').read_bytes(), crlf.encode())
            self.assertEqual(sorted(p.name for p in (Path(tmp) / '.codex').iterdir()),
                             ['config.toml', 'config.toml.pre-mxc'])

    def test_default_run_stages_t3_homes_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_homes(tmp)
            self.assertEqual(self.run_quiet('stage', tmp)[0], 0)
            parsed = tomllib.loads((Path(tmp) / '.codex-hub-personal' / 'config.toml').read_text())
            self.assertEqual(parsed['windows']['sandbox'], 'mxc')

    def test_one_bad_home_does_not_stop_the_others(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_homes(tmp)
            (Path(tmp) / '.codex' / 'config.toml').write_text('windows = { sandbox = "elevated" }\n')
            code, out = self.run_quiet('stage', tmp, ())
            self.assertEqual(code, 1)
            self.assertIn('.codex:', out)
            parsed = tomllib.loads((Path(tmp) / '.codex-hub-personal' / 'config.toml').read_text())
            self.assertEqual(parsed['windows']['sandbox'], 'mxc')

    def test_backup_is_refreshed_while_unstaged(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_homes(tmp)
            backup = Path(tmp) / '.codex' / 'config.toml.pre-mxc'
            backup.write_text('stale = true\n')
            self.assertEqual(self.run_quiet('stage', tmp)[0], 0)
            self.assertEqual(backup.read_text(), NAMED)
            backup_after = backup.read_text()
            self.assertEqual(self.run_quiet('stage', tmp)[0], 0)  # restage keeps the original backup
            self.assertEqual(backup.read_text(), backup_after)

    def test_a_marker_inside_a_comment_still_gets_a_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = NAMED.replace('model = "gpt"', 'model = "gpt"  # see ' + codex_mxc.START + ' notes')
            self.make_homes(tmp, text)
            self.assertEqual(self.run_quiet('stage', tmp)[0], 0)
            self.assertEqual((Path(tmp) / '.codex' / 'config.toml.pre-mxc').read_text(), text)

    def test_rollback_leaves_unstaged_homes_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_homes(tmp)
            code, _ = self.run_quiet('rollback', tmp, ())
            self.assertEqual(code, 1)
            self.assertEqual((Path(tmp) / '.codex' / 'config.toml').read_text(), NAMED)


class FakeAliases:
    """GetLogicalDrives and one logon session's DOS devices (stacked, as DefineDosDevice keeps
    them), over a shared HKCU Run key."""

    def __init__(self, letters='C', devices=None, run=None, interactive=True):
        self.stacks = {letter: [f'\\Device\\HarddiskVolume{i}'] for i, letter in enumerate(letters)}
        for letter, target in (devices or {}).items():
            self.stacks[letter] = [target]
        self.run = run if run is not None else {}
        self.is_interactive = interactive
        self.fail = set()  # 'define', 'remove' or 'set_run': raise OSError once

    @property
    def devices(self):
        """The active mapping of each defined letter."""
        return {letter: stack[0] for letter, stack in self.stacks.items() if stack}

    def push(self, letter, target):
        """Another program defines `letter:` over whatever it mapped (DefineDosDevice stacks)."""
        self.stacks.setdefault(letter, []).insert(0, target)

    def session(self, interactive):
        """Another logon session of the same user: its own devices, the same Run key."""
        return FakeAliases(letters='C', run=self.run, interactive=interactive)

    def maybe_fail(self, what):
        if what in self.fail:
            self.fail.discard(what)
            raise OSError(5, f'{what} failed')

    def interactive(self):
        return self.is_interactive

    def drive_mask(self):
        return sum(1 << (ord(letter) - ord('A')) for letter in self.devices)

    def targets(self, letter):
        return list(self.stacks.get(letter, []))

    def define(self, letter, folder):
        self.maybe_fail('define')
        self.push(letter, '\\??\\' + folder)

    def remove(self, letter, folder):
        self.maybe_fail('remove')
        stack = self.stacks[letter]
        stack.remove('\\??\\' + folder)  # DDD_EXACT_MATCH_ON_REMOVE: that mapping, wherever it is
        if not stack:
            del self.stacks[letter]

    def run_values(self):
        return dict(self.run)

    def set_run(self, name, data):
        self.maybe_fail('set_run')
        self.run[name] = data

    def delete_run(self, name):
        del self.run[name]


GIT = HOME + r'\git'
WORKTREES = HOME + r'\.t3\worktrees'
SUBST = r'C:\Windows\System32\conhost.exe --headless C:\Windows\System32\subst.exe '


def alias(letter, folder):
    return SUBST + f'{letter}: {folder}'


class AliasTests(unittest.TestCase):
    def run_quiet(self, mode, tmp, api, read_roots=(GIT, WORKTREES), text=NAMED):
        if not (Path(tmp) / '.codex').exists():
            (Path(tmp) / '.codex').mkdir()
            with open(Path(tmp) / '.codex' / 'config.toml', 'w', newline='') as handle:
                handle.write(text)
        with redirect_stdout(io.StringIO()) as out:
            code = codex_mxc.run(mode, tmp, (), profile_root=HOME, read_roots=list(read_roots), aliases=api)
        return code, out.getvalue()

    def test_stage_aliases_each_read_grant_live_and_at_logon(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            code, out = self.run_quiet('stage', tmp, api)
        self.assertEqual(code, 0, out)
        # Folders take letters from Z down in path order: .t3\worktrees sorts before git.
        self.assertEqual(api.run, {'codex-mxc-alias-Z': alias('Z', WORKTREES),
                                   'codex-mxc-alias-Y': alias('Y', GIT)})
        self.assertEqual(api.devices['Z'], '\\??\\' + WORKTREES)
        self.assertEqual(api.devices['Y'], '\\??\\' + GIT)
        self.assertIn('alias Y: -> ' + GIT + ' (logon entry, live)', out)

    def test_a_letter_in_use_or_named_by_a_foreign_entry_is_skipped(self):
        api = FakeAliases(letters='CZ', run={'Codex-MXC-Alias-Y': 'something else'})
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=[GIT])[0], 0)
        self.assertEqual(api.devices['X'], '\\??\\' + GIT)
        self.assertEqual(api.devices['Z'], '\\Device\\HarddiskVolume1')
        self.assertEqual(api.run['Codex-MXC-Alias-Y'], 'something else')

    def test_restage_keeps_the_letter_and_redefines_it_after_logoff(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            fresh = api.session(interactive=True)  # a new logon before the Run entry ran
            self.assertEqual(self.run_quiet('stage', tmp, fresh, read_roots=[GIT])[0], 0)
        self.assertEqual(fresh.devices['Z'], '\\??\\' + GIT)
        self.assertEqual(api.run, {'codex-mxc-alias-Z': alias('Z', GIT)})

    def test_a_saved_letter_taken_by_another_device_moves(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            fresh = api.session(interactive=True)
            fresh.push('Z', '\\Device\\HarddiskVolume7')  # a USB drive took Z at logon
            code, out = self.run_quiet('check', tmp, fresh, read_roots=[GIT])
            self.assertEqual(code, 1)
            self.assertIn('collides with', out)
            self.assertEqual(self.run_quiet('stage', tmp, fresh, read_roots=[GIT])[0], 0)
        self.assertEqual(fresh.devices['Z'], '\\Device\\HarddiskVolume7')
        self.assertEqual(fresh.devices['Y'], '\\??\\' + GIT)
        self.assertEqual(api.run, {'codex-mxc-alias-Y': alias('Y', GIT)})

    def test_check_fails_and_says_what_to_run_when_an_alias_is_missing(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            self.assertEqual(self.run_quiet('check', tmp, api, read_roots=[GIT])[0], 0)
            api.run.clear()
            code, out = self.run_quiet('check', tmp, api, read_roots=[GIT])
        self.assertEqual(code, 1)
        self.assertIn('alias missing for ' + GIT, out)
        self.assertIn('codex_mxc.py stage', out)

    def test_check_from_session_0_checks_only_the_logon_entry(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            code, out = self.run_quiet('check', tmp, api.session(interactive=False), read_roots=[GIT])
        self.assertEqual(code, 0, out)
        self.assertIn('live state not visible from session 0', out)

    def test_stage_and_rollback_from_session_0_change_nothing(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            ssh = api.session(interactive=False)
            code, out = self.run_quiet('stage', tmp, ssh, read_roots=[GIT])
            self.assertEqual(code, 1)
            self.assertIn('interactive session', out)
            self.assertEqual((api.run, set(ssh.devices)), ({}, {'C'}))
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            staged = (Path(tmp) / '.codex' / 'config.toml').read_text()
            code, out = self.run_quiet('rollback', tmp, ssh, read_roots=[GIT])
            self.assertEqual((Path(tmp) / '.codex' / 'config.toml').read_text(), staged)  # homes untouched
        self.assertEqual(code, 1)
        self.assertIn('nothing rolled back', out)
        self.assertEqual(api.run, {'codex-mxc-alias-Z': alias('Z', GIT)})
        self.assertEqual(api.devices['Z'], '\\??\\' + GIT)

    def test_rollback_removes_only_its_own_entries_and_aliases(self):
        api = FakeAliases(devices={'S': '\\??\\' + GIT},  # a manual subst of the same folder
                          run={'OneDrive': 'onedrive.exe', 'codex-mxc-alias-Q': alias('Q', GIT) + ' /x'})
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api)
            api.push('Z', '\\??\\C:\\someone-elses')  # defined over ours: remove ours only
            self.run_quiet('rollback', tmp, api)
        self.assertEqual(api.run, {'OneDrive': 'onedrive.exe', 'codex-mxc-alias-Q': alias('Q', GIT) + ' /x'})
        self.assertEqual(api.devices['S'], '\\??\\' + GIT)
        self.assertEqual(api.stacks['Z'], ['\\??\\C:\\someone-elses'])
        self.assertNotIn('Y', api.devices)

    def test_rollback_needs_no_codex_home(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            (Path(tmp) / '.codex' / 'config.toml').unlink()
            self.run_quiet('rollback', tmp, api, read_roots=[GIT])
        self.assertEqual((api.run, set(api.devices)), ({}, {'C'}))

    def test_a_failed_define_takes_back_the_new_entry(self):
        api = FakeAliases()
        api.fail.add('define')
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=[GIT])[0], 1)
            self.assertEqual((api.run, set(api.devices)), ({}, {'C'}))  # nothing defines it at logon
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=[GIT])[0], 0)
        self.assertEqual(api.devices['Z'], '\\??\\' + GIT)

    def test_a_failed_define_after_logoff_keeps_the_existing_entry(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            fresh = api.session(interactive=True)
            fresh.fail.add('define')
            self.assertEqual(self.run_quiet('stage', tmp, fresh, read_roots=[GIT])[0], 1)
        self.assertEqual(api.run, {'codex-mxc-alias-Z': alias('Z', GIT)})

    def test_a_failed_move_keeps_the_old_entry(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            api.push('Z', '\\Device\\HarddiskVolume7')  # ours is stacked under it
            api.fail.add('set_run')
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=[GIT])[0], 1)
            self.assertEqual(api.run, {'codex-mxc-alias-Z': alias('Z', GIT)})
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=[GIT])[0], 0)
        self.assertEqual(api.run, {'codex-mxc-alias-Y': alias('Y', GIT)})
        self.assertEqual(api.stacks['Z'], ['\\Device\\HarddiskVolume7'])  # ours removed from under it
        self.assertEqual(api.devices['Y'], '\\??\\' + GIT)

    def test_a_move_whose_define_fails_keeps_the_old_entry(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            api.push('Z', '\\Device\\HarddiskVolume7')
            api.fail.add('define')
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=[GIT])[0], 1)
        self.assertEqual(api.run, {'codex-mxc-alias-Z': alias('Z', GIT)})
        self.assertEqual(api.stacks['Z'], ['\\Device\\HarddiskVolume7', '\\??\\' + GIT])

    def test_a_move_whose_old_cleanup_fails_is_flagged_and_retried(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            api.push('Z', '\\Device\\HarddiskVolume7')  # ours is stacked under it
            api.fail.add('remove')
            code, out = self.run_quiet('stage', tmp, api, read_roots=[GIT])
            self.assertEqual(code, 1)
            self.assertIn('next stage retries it', out)
            self.assertEqual(set(api.run), {'codex-mxc-alias-Z', 'codex-mxc-alias-Y'})
            code, out = self.run_quiet('check', tmp, api, read_roots=[GIT])
            self.assertEqual(code, 1)
            self.assertIn('alias Z: -> ' + GIT + ' is a leftover second entry', out)
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=[GIT])[0], 0)
            self.assertEqual(self.run_quiet('check', tmp, api, read_roots=[GIT])[0], 0)
        self.assertEqual(api.run, {'codex-mxc-alias-Y': alias('Y', GIT)})
        self.assertEqual(api.stacks['Z'], ['\\Device\\HarddiskVolume7'])
        self.assertEqual(api.devices['Y'], '\\??\\' + GIT)

    def test_rollback_from_another_logon_says_where_the_alias_still_lives(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            code, out = self.run_quiet('rollback', tmp, api.session(interactive=True), read_roots=[GIT])
        self.assertEqual(code, 0, out)
        self.assertEqual(api.run, {})
        self.assertIn('not live in this session', out)

    def test_a_failed_removal_keeps_the_entry_for_a_retry(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api, read_roots=[GIT])
            api.fail.add('remove')
            self.assertEqual(self.run_quiet('rollback', tmp, api, read_roots=[GIT])[0], 1)
            self.assertEqual(api.run, {'codex-mxc-alias-Z': alias('Z', GIT)})
            self.run_quiet('rollback', tmp, api, read_roots=[GIT])
        self.assertEqual((api.run, set(api.devices)), ({}, {'C'}))

    def test_a_folder_no_longer_granted_loses_its_alias_and_check_flags_it(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            self.run_quiet('stage', tmp, api)
            code, out = self.run_quiet('check', tmp, api, read_roots=[GIT])
            self.assertEqual(code, 1)  # the profile no longer matches either
            self.assertIn('no longer granted', out)
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=[GIT])[0], 0)
        self.assertEqual(api.run, {'codex-mxc-alias-Y': alias('Y', GIT)})
        self.assertNotIn('Z', api.devices)

    def test_denied_and_appdata_mount_folders_get_no_alias(self):
        api = FakeAliases()
        roots = [HOME + r'\.ssh\vault', HOME + r'\AppData\Local\dd', GIT]
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=roots)[0], 0)
        self.assertEqual(api.run, {'codex-mxc-alias-Z': alias('Z', GIT)})

    def test_a_home_stage_refused_lends_no_grant(self):
        api = FakeAliases()
        refused = NAMED.replace('sandbox = "elevated"', 'sandbox = "mxc"').replace(
            'default_permissions = ":workspace"', 'default_permissions = "workspace-mxc"') + (
            '\n[permissions.workspace-mxc]\nextends = ":workspace"\n'
            '[permissions.workspace-mxc.filesystem]\n\'C:\\Users\\someone\\elsewhere\' = "read"\n')
        with tempfile.TemporaryDirectory() as tmp:
            code, _ = self.run_quiet('stage', tmp, api, read_roots=[GIT], text=refused)
        self.assertEqual(code, 1)
        self.assertEqual((api.run, set(api.devices)), ({}, {'C'}))

    def test_paths_with_spaces_are_quoted_and_long_commands_refused(self):
        spaced = HOME + r'\my code'
        self.assertEqual(codex_mxc.alias_command('Z', spaced), SUBST + 'Z: "' + spaced + '"')
        self.assertEqual(codex_mxc.owned_folder('codex-mxc-alias-Z', SUBST + 'Z: "' + spaced + '"'), spaced)
        self.assertIsNone(codex_mxc.owned_folder('codex-mxc-alias-Y', SUBST + 'Z: ' + GIT))
        for switch in ('/d', '"/d"', 'git', r'\\server\share', 'C:\\a" /d'):
            self.assertIsNone(codex_mxc.owned_folder('codex-mxc-alias-Z', SUBST + 'Z: ' + switch), switch)
        # The Run limit is 260 UTF-16 units, inclusive; a supplementary character takes two.
        room = 260 - len(codex_mxc.alias_command('Z', HOME + '\\'))
        exact, over = HOME + '\\' + 'x' * room, HOME + '\\' + 'x' * (room - 1) + '\U0001F600'
        self.assertEqual(codex_mxc.command_units(codex_mxc.alias_command('Z', exact)), 260)
        self.assertEqual(len(codex_mxc.alias_command('Z', over)), 260)  # code points fit, units do not
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            code, out = self.run_quiet('stage', tmp, api, read_roots=[over])
            self.assertEqual(code, 1)
            self.assertIn('260 characters', out)
            self.assertEqual(api.run, {})
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_quiet('stage', tmp, api, read_roots=[exact])[0], 0)
        self.assertEqual(api.run, {'codex-mxc-alias-Z': codex_mxc.alias_command('Z', exact)})

    def test_an_unstaged_home_makes_no_alias(self):
        api = FakeAliases()
        with tempfile.TemporaryDirectory() as tmp:
            code, _ = self.run_quiet('check', tmp, api)
        self.assertEqual(code, 1)
        self.assertEqual((api.run, set(api.devices)), ({}, {'C'}))


if __name__ == '__main__':
    unittest.main()
