"""Tests for codex_mxc.py: python -m unittest local-patches/test_codex_mxc.py"""
import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import codex_mxc  # noqa: E402

HOME = r'C:\Users\someone'
LEGACY_CONFIG = '''model = "gpt"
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


class RenderTests(unittest.TestCase):
    def test_stage_switches_to_mxc_with_credential_denies(self):
        new = codex_mxc.render(LEGACY_CONFIG, 'stage', HOME)
        parsed = tomllib.loads(new)
        self.assertEqual(parsed['default_permissions'], 'workspace-mxc')
        self.assertEqual(parsed['windows'], {'sandbox': 'mxc'})
        profile = parsed['permissions']['workspace-mxc']
        self.assertEqual(profile['extends'], ':workspace')
        self.assertEqual(profile['network'], {'enabled': True})
        fs = profile['filesystem']
        self.assertEqual(fs[r'C:\Users\someone\.ssh'], 'deny')
        self.assertEqual(fs[r'C:\Users\someone\.aws'], 'deny')
        self.assertEqual(fs[r'C:\Users\someone\.gnupg'], 'deny')
        self.assertEqual(set(fs.values()), {'deny'})
        self.assertEqual(len(fs), 12)
        # Everything else survives byte for byte.
        for line in LEGACY_CONFIG.splitlines():
            if 'elevated' not in line and ':workspace"' not in line:
                self.assertIn(line, new.splitlines())

    def test_stage_is_idempotent_and_check_sees_it(self):
        once = codex_mxc.render(LEGACY_CONFIG, 'stage', HOME)
        self.assertEqual(codex_mxc.render(once, 'stage', HOME), once)

    def test_rollback_restores_legacy_settings(self):
        staged = codex_mxc.render(LEGACY_CONFIG, 'stage', HOME)
        back = codex_mxc.render(staged, 'rollback', HOME)
        self.assertEqual(tomllib.loads(back), tomllib.loads(LEGACY_CONFIG))
        self.assertNotIn('codex-mxc', back)

    def test_volume_junctions_get_read_grants(self):
        roots = [r'C:\Users\someone\git', r'C:\Users\someone\.t3\worktrees']
        new = codex_mxc.render(LEGACY_CONFIG, 'stage', HOME, roots)
        fs = tomllib.loads(new)['permissions']['workspace-mxc']['filesystem']
        self.assertEqual(fs[r'C:\Users\someone\git'], 'read')
        self.assertEqual(fs[r'C:\Users\someone\.t3\worktrees'], 'read')
        self.assertEqual(codex_mxc.render(new, 'stage', HOME, roots), new)
        # A junction that appears later makes check report the home as stale.
        self.assertNotEqual(codex_mxc.render(new, 'stage', HOME, roots + [r'C:\Users\someone\src']), new)

    def test_network_follows_workspace_write_setting(self):
        config = LEGACY_CONFIG.replace('network_access = true', 'network_access = false')
        parsed = tomllib.loads(codex_mxc.render(config, 'stage', HOME))
        self.assertEqual(parsed['permissions']['workspace-mxc']['network'], {'enabled': False})

    def test_config_without_windows_table_gets_one(self):
        config = 'model = "gpt"\n\n[tui]\nx = 1\n'
        parsed = tomllib.loads(codex_mxc.render(config, 'stage', HOME))
        self.assertEqual(parsed['windows'], {'sandbox': 'mxc'})
        self.assertEqual(parsed['default_permissions'], 'workspace-mxc')
        self.assertEqual(parsed['tui'], {'x': 1})

    def test_crlf_is_kept(self):
        crlf = LEGACY_CONFIG.replace('\n', '\r\n')
        new = codex_mxc.render(crlf, 'stage', HOME)
        self.assertNotIn('\n', new.replace('\r\n', ''))

    def test_header_text_inside_a_string_is_not_a_table(self):
        new = codex_mxc.render(LEGACY_CONFIG, 'stage', HOME)
        self.assertIn('extra_policy = "# policy [windows]\\nsandbox = nope"', new)

    def test_unbalanced_markers_refuse(self):
        with self.assertRaises(codex_mxc.StageError):
            codex_mxc.render(LEGACY_CONFIG + codex_mxc.START + '\n', 'stage', HOME)

    def test_unparseable_config_refuses(self):
        with self.assertRaises(codex_mxc.StageError):
            codex_mxc.render('[windows\n', 'stage', HOME)


class RunTests(unittest.TestCase):
    def test_stage_check_rollback_over_every_codex_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ('.codex', '.codex-hub-personal'):
                (Path(tmp) / name).mkdir()
                (Path(tmp) / name / 'config.toml').write_text(LEGACY_CONFIG, encoding='utf-8')
            (Path(tmp) / '.codex-empty').mkdir()
            (Path(tmp) / '.codexbar').mkdir()
            (Path(tmp) / '.codexbar' / 'config.toml').write_text(LEGACY_CONFIG, encoding='utf-8')
            quiet = io.StringIO()
            everything = ()
            with redirect_stdout(quiet):
                self.assertEqual(codex_mxc.run('check', tmp, everything), 1)
                self.assertEqual(codex_mxc.run('stage', tmp, everything), 0)
                self.assertEqual(codex_mxc.run('check', tmp, everything), 0)
            for name in ('.codex', '.codex-hub-personal'):
                config = Path(tmp) / name / 'config.toml'
                self.assertEqual(tomllib.loads(config.read_text())['windows']['sandbox'], 'mxc')
                self.assertEqual(config.with_name('config.toml.pre-mxc').read_text(), LEGACY_CONFIG)
            self.assertEqual((Path(tmp) / '.codexbar' / 'config.toml').read_text(), LEGACY_CONFIG)
            with redirect_stdout(quiet):
                self.assertEqual(codex_mxc.run('rollback', tmp, everything), 0)
                self.assertEqual(codex_mxc.run('check', tmp, everything), 1)
            for name in ('.codex', '.codex-hub-personal'):
                config = Path(tmp) / name / 'config.toml'
                self.assertEqual(tomllib.loads(config.read_text()), tomllib.loads(LEGACY_CONFIG))


    def test_t3_homes_are_skipped_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ('.codex', '.codex-hub-personal'):
                (Path(tmp) / name).mkdir()
                (Path(tmp) / name / 'config.toml').write_text(LEGACY_CONFIG, encoding='utf-8')
            with redirect_stdout(io.StringIO()):
                self.assertEqual(codex_mxc.main(['stage', '--home', tmp]), 0)
                self.assertEqual(codex_mxc.main(['check', '--home', tmp]), 0)
            self.assertEqual((Path(tmp) / '.codex-hub-personal' / 'config.toml').read_text(), LEGACY_CONFIG)
            staged = tomllib.loads((Path(tmp) / '.codex' / 'config.toml').read_text())
            self.assertEqual(staged['windows']['sandbox'], 'mxc')


if __name__ == '__main__':
    unittest.main()
