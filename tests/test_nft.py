"""Kernel/systemd integration tests. Run only in the disposable tests/Dockerfile container."""

import json
import os
from pathlib import Path
import selectors
import signal
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "nft.sh"
PO0 = SCRIPT.with_name("nft-po0.sh")
UNIT_DIR = Path("/etc/systemd/system")
DOCKER_SETUP = Path("/var/tmp/nft-test-docker-start")


def run(*args, check=True, **kwargs):
    return subprocess.run(args, text=True, capture_output=True, check=check, timeout=45, **kwargs)


def require_container():
    if os.environ.get("NFTMGR_INTEGRATION") != "1" or not Path("/.dockerenv").exists() or os.geteuid() != 0:
        raise unittest.SkipTest("Requires the privileged, disposable tests/Dockerfile container")


def configure_docker_fixture():
    # Use the real iptables-nft backend and real systemd service lifecycle. This
    # fixture models Docker rebuilding its filter chains, without a nested daemon.
    DOCKER_SETUP.write_text("""#!/bin/sh
set -eu
nft delete table ip filter 2>/dev/null || true
iptables-nft -P FORWARD DROP
iptables-nft -N DOCKER-USER
iptables-nft -A DOCKER-USER -j RETURN
iptables-nft -A FORWARD -j DOCKER-USER
""")
    DOCKER_SETUP.chmod(0o755)
    (UNIT_DIR / "docker.service").write_text(f"""[Unit]
Description=Disposable Docker firewall lifecycle fixture
[Service]
Type=simple
ExecStartPre={DOCKER_SETUP}
ExecStart=/usr/bin/sleep infinity
[Install]
WantedBy=multi-user.target
""")


class ForwardingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_container()
        run("systemctl", "show-environment")
        configure_docker_fixture()

    def setUp(self):
        run("systemctl", "stop", "docker.service", "nft-forward.service", check=False)
        run("systemctl", "disable", "nft-forward.service", check=False)
        (UNIT_DIR / "nft-forward.service").unlink(missing_ok=True)
        (UNIT_DIR / "docker.service.d/50-nft-forward.conf").unlink(missing_ok=True)
        run("systemctl", "daemon-reload")
        run("nft", "flush", "ruleset")
        run(str(DOCKER_SETUP))
        self.tmp = Path(tempfile.mkdtemp(prefix="nft-test-", dir="/var/tmp"))
        self.conf = self.tmp / "nftables.conf"
        self.env = dict(os.environ, NFT_CONF=str(self.conf), SYSCTL_FILE=str(self.tmp / "sysctl.conf"),
                        NFTMGR_INSTALL_PATH=str(self.tmp / "installed/nft-forward"),
                        NFTMGR_LOCK_FILE=str(self.tmp / "lock"))
        self.server = None

    def tearDown(self):
        run("systemctl", "stop", "docker.service", "nft-forward.service", check=False)
        if self.server:
            self.server.terminate()
            self.server.wait(timeout=5)
            self.server.stdout.close()
            self.server.stderr.close()
        for ns in ("nft-client", "nft-server"):
            run("ip", "netns", "del", ns, check=False)
        for device in ("r-client", "r-server"):
            run("ip", "link", "del", device, check=False)
        shutil.rmtree(self.tmp)

    def script(self, *args, check=True, env=None):
        result = run("bash", str(SCRIPT), *args, env=env or self.env, check=False)
        if check:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def metadata(self, port=29595, target="209.209.59.174", remote=19595, source=None, both=True):
        self.conf.write_text("\n".join(
            f"# RULE {proto} {port} {target} {remote}" + (f" {source}" if source else "")
            for proto in (("tcp", "udp") if both else ("tcp",))
        ) + "\n")

    def legacy(self, combined=False):
        rules = ("meta l4proto { tcp, udp } th dport 29595 dnat to 209.209.59.174:19595"
                 if combined else "tcp dport 29595 dnat to 209.209.59.174:19595\n"
                 "udp dport 29595 dnat to 209.209.59.174:19595")
        self.conf.write_text(f"""table ip nft_mgr_nat {{
 chain prerouting {{
  type nat hook prerouting priority dstnat; policy accept;
  {rules}
 }}
 chain postrouting {{
  type nat hook postrouting priority srcnat; policy accept;
  ip daddr 209.209.59.174 tcp dport 19595 masquerade
  ip daddr 209.209.59.174 udp dport 19595 masquerade
 }}
}}
""")

    def historical(self, target="209.209.59.174"):
        # Exact schema emitted by repository revisions aa8ce36 / da87bd0.
        records = [f"{proto} 29595 {target} 19595" for proto in ("tcp", "udp")]
        self.conf.write_text("\n".join([
            "#!/usr/sbin/nft -f", "flush ruleset", "",
            "# Managed by nft.sh (generic forward)",
            "# === nft.sh managed records begin ===",
            *(f"# RULE {record}" for record in records),
            "# === nft.sh managed records end ===", "",
            "table ip nat {", " chain prerouting {",
            "  type nat hook prerouting priority dstnat; policy accept;",
            *(f"  meta l4proto {proto} {proto} dport 29595 dnat to {target}:19595"
              for proto in ("tcp", "udp")),
            " }", " chain postrouting {",
            "  type nat hook postrouting priority srcnat; policy accept;",
            *(f"  ip daddr {target} meta l4proto {proto} {proto} dport 19595 masquerade"
              for proto in ("tcp", "udp")),
            " }", "}", "",
        ]))

    def assert_drop(self):
        self.assertIn("-P FORWARD DROP", run("iptables-nft", "-S", "FORWARD").stdout)

    def assert_single_jump(self):
        rules = json.loads(run("nft", "-j", "list", "chain", "ip", "filter", "DOCKER-USER").stdout)
        jumps = [item["rule"] for item in rules["nftables"] if "rule" in item
                 and item["rule"].get("comment") == "nft_sh_managed_forward_jump"]
        self.assertEqual(len(jumps), 1)

    def test_default_path_keeps_debian_firewall_and_finds_legacy_config(self):
        env = self.env.copy()
        del env["NFT_CONF"]
        system = Path("/etc/nftables.conf")
        managed = Path("/etc/nft-forward.conf")
        stock = system.read_bytes()
        self.addCleanup(system.write_bytes, stock)
        self.assertFalse(managed.exists())
        self.addCleanup(managed.unlink, missing_ok=True)
        run("nft", "-f", str(system))
        before = run("nft", "-as", "list", "table", "inet", "filter").stdout
        result = self.script("add", "30001", "192.0.2.1:443", "-y", env=env)
        self.assertIn("repair", result.stderr)
        self.assertFalse((UNIT_DIR / "nft-forward.service").exists())
        self.assertIn("# RULE tcp 30001", managed.read_text())
        self.assertEqual(system.read_bytes(), stock)
        self.assertEqual(run("nft", "-as", "list", "table", "inet", "filter").stdout, before)

        self.legacy()
        system.write_bytes(self.conf.read_bytes())
        self.assertIn("30001/tcp", self.script("list", env=env).stdout)
        managed.unlink()
        self.script("apply", env=env)
        self.assertIn("# RULE tcp 29595", system.read_text())
        self.assertFalse(managed.exists())
        system.write_text("# RULE tcp 30002 192.0.2.1 443\n")
        self.assertIn("30002/tcp", self.script("list", env=env).stdout)

    def test_test_mode_recovery_never_invokes_system_tools(self):
        self.metadata()
        log = self.tmp / "calls"
        for cmd in ("nft", "sysctl", "systemctl"):
            stub = self.tmp / cmd
            stub.write_text(f'#!/bin/sh\necho "$0 $*" >> {log}\nexit 1\n')
            stub.chmod(0o755)
        env = dict(self.env, NFTMGR_TEST_MODE="1", PATH=f"{self.tmp}:{os.environ['PATH']}")
        self.script("repair", env=env)
        self.script("add", "29596", "tcp", "192.0.2.1:80", "-y", env=env)
        for cmd in ("restore", "restore-docker"):
            with self.subTest(cmd=cmd):
                self.script(cmd, env=env)
        self.assertFalse(log.exists())
        self.assertFalse(Path(self.env["SYSCTL_FILE"]).exists())

    def test_add_requires_confirmation_and_successful_port_check(self):
        args = ("bash", str(SCRIPT), "add", "29595", "tcp", "192.0.2.1:80")
        self.assertNotEqual(run(*args, env=self.env, input="", check=False).returncode, 0)
        ss = self.tmp / "ss"
        ss.write_text("#!/bin/sh\nexit 1\n")
        ss.chmod(0o755)
        env = dict(self.env, PATH=f"{self.tmp}:{os.environ['PATH']}")
        self.assertNotEqual(run(*args, "-y", env=env, check=False).returncode, 0)
        self.assertFalse(self.conf.exists())

        run("bash", str(PO0), "set-ip", "10.88.2.1", env=self.env)
        saved = self.conf.read_bytes()
        args = ("bash", str(PO0), "add", "29595", "tcp", "192.0.2.1:80")
        self.assertNotEqual(run(*args, env=self.env, input="", check=False).returncode, 0)
        self.assertNotEqual(run(*args, "-y", env=env, check=False).returncode, 0)
        self.assertEqual(self.conf.read_bytes(), saved)

    def test_old_four_field_records_and_backup(self):
        self.metadata()
        old = self.conf.read_text()
        run("iptables-nft", "-I", "DOCKER-USER", "1", "-s", "198.51.100.10", "-j", "DROP",
            "-m", "comment", "--comment", "unrelated-user-rule")
        self.script("repair")
        self.assertEqual(next(self.tmp.glob("nftables.conf.bak.*")).read_text(), old)
        self.assertIn("# RULE tcp 29595 209.209.59.174 19595 any", self.conf.read_text())
        self.assertIn("ip saddr 198.51.100.10", run("nft", "list", "chain", "ip", "filter", "DOCKER-USER").stdout)
        self.assert_drop()
        self.assert_single_jump()
        installed = Path(self.env["NFTMGR_INSTALL_PATH"])
        installed.chmod(0o644)
        self.script("repair")
        self.assertTrue(os.access(installed, os.X_OK))

    def test_legacy_bare_split_and_combined_dnat(self):
        for combined in (False, True):
            with self.subTest(combined=combined):
                self.legacy(combined)
                self.script("repair")
                self.assertIn("# RULE tcp 29595", self.conf.read_text())
                self.assertIn("# RULE udp 29595", self.conf.read_text())
                self.assert_single_jump()
        self.assert_drop()

    def test_historical_nat_migration_removes_old_mapping(self):
        self.network()
        self.historical(target="10.88.2.2")
        original = self.conf.read_text()
        run("nft", "-f", str(self.conf))
        run(str(DOCKER_SETUP))
        self.assertIn("29595/tcp", self.script("list").stdout)
        self.script("repair")
        self.assertEqual(next(self.tmp.glob("*.bak.*")).read_text(), original)
        for chain in ("prerouting", "postrouting"):
            self.assertNotIn("dnat to" if chain == "prerouting" else "masquerade",
                             run("nft", "list", "chain", "ip", "nat", chain).stdout)
        self.assertIn("table ip nft_mgr_nat", self.conf.read_text())
        self.probe("tcp")
        self.probe("udp")
        self.script("del", "1", "-y")
        self.probe("tcp", success=False)
        self.probe("udp")
        self.assert_drop()

    def test_historical_saved_rules_without_runtime_nat(self):
        self.historical()
        self.script("repair")
        self.assertIn("# RULE tcp 29595 209.209.59.174 19595 any", self.conf.read_text())
        self.assertNotEqual(run("nft", "list", "table", "ip", "nat", check=False).returncode, 0)
        self.assert_drop()

    def test_historical_mixed_or_changed_runtime_nat_is_untouched(self):
        for modification in ("docker-chain", "extra-rule", "extra-masquerade", "changed-target"):
            with self.subTest(modification=modification):
                self.historical()
                original = self.conf.read_text()
                run("nft", "-f", str(self.conf))
                run(str(DOCKER_SETUP))
                if modification == "docker-chain":
                    run("nft", "add", "chain", "ip", "nat", "DOCKER")
                elif modification == "extra-rule":
                    run("nft", "add", "rule", "ip", "nat", "prerouting", "tcp", "dport", "29999",
                        "dnat", "to", "192.0.2.1:80")
                elif modification == "extra-masquerade":
                    run("nft", "add", "rule", "ip", "nat", "postrouting", "ip", "daddr", "209.209.59.174",
                        "tcp", "dport", "19595", "masquerade")
                else:
                    run("nft", "flush", "chain", "ip", "nat", "prerouting")
                    run("nft", "add", "rule", "ip", "nat", "prerouting", "tcp", "dport", "29595",
                        "dnat", "to", "209.209.59.174:19595")
                before = run("nft", "-a", "-s", "list", "ruleset").stdout
                self.assertNotEqual(self.script("repair", check=False).returncode, 0)
                self.assertEqual(self.conf.read_text(), original)
                self.assertEqual(run("nft", "-a", "-s", "list", "ruleset").stdout, before)

    def test_historical_config_must_match_its_original_schema(self):
        for modification in ("extra-chain", "wrong-header", "stale-record"):
            with self.subTest(modification=modification):
                self.historical()
                original = self.conf.read_text()
                if modification == "extra-chain":
                    original = original.replace("table ip nat {", "table ip nat {\n chain foreign { }")
                elif modification == "wrong-header":
                    original = original.replace("# Managed by nft.sh (generic forward)", "# Other firewall")
                else:
                    original = original.replace("# RULE tcp 29595", "# RULE tcp 29596")
                self.conf.write_text(original)
                before = run("nft", "-a", "-s", "list", "ruleset").stdout
                self.assertNotEqual(self.script("repair", check=False).returncode, 0)
                self.assertEqual(self.conf.read_text(), original)
                self.assertEqual(run("nft", "-a", "-s", "list", "ruleset").stdout, before)

    def test_bare_import_rejects_custom_snat_missing_masquerade_and_extra_chains(self):
        for modification in ("custom-snat", "missing-masquerade", "extra-masquerade", "extra-chain"):
            with self.subTest(modification=modification):
                self.legacy()
                original = self.conf.read_text()
                if modification == "custom-snat":
                    original = original.replace("masquerade", "snat to 192.0.2.99")
                elif modification == "missing-masquerade":
                    original = original.replace("ip daddr 209.209.59.174 udp dport 19595 masquerade", "")
                elif modification == "extra-masquerade":
                    original = original.replace("  ip daddr 209.209.59.174 tcp dport 19595 masquerade",
                                                "  ip daddr 192.0.2.1 tcp dport 80 masquerade\n"
                                                "  ip daddr 209.209.59.174 tcp dport 19595 masquerade")
                else:
                    original = original.replace("table ip nft_mgr_nat {", "table ip nft_mgr_nat {\n chain foreign { }")
                self.conf.write_text(original)
                before = run("nft", "-a", "-s", "list", "ruleset").stdout
                self.assertNotEqual(self.script("repair", check=False).returncode, 0)
                self.assertEqual(self.conf.read_text(), original)
                self.assertEqual(run("nft", "-a", "-s", "list", "ruleset").stdout, before)

    def test_runtime_only_custom_snat_is_not_imported(self):
        self.legacy()
        self.conf.write_text(self.conf.read_text().replace("masquerade", "snat to 192.0.2.99"))
        run("nft", "-f", str(self.conf))
        self.conf.unlink()
        before = run("nft", "-a", "-s", "list", "ruleset").stdout
        self.assertNotEqual(self.script("repair", check=False).returncode, 0)
        self.assertFalse(self.conf.exists())
        self.assertEqual(run("nft", "-a", "-s", "list", "ruleset").stdout, before)

    def test_failed_historical_migration_keeps_old_table_and_config(self):
        self.historical()
        original = self.conf.read_text()
        run("nft", "-f", str(self.conf))
        run(str(DOCKER_SETUP))
        before = run("nft", "-a", "-s", "list", "ruleset").stdout
        wrapper_dir = self.tmp / "bin"
        wrapper_dir.mkdir()
        wrapper = wrapper_dir / "nft"
        wrapper.write_text("""#!/bin/bash
if [[ "$1" == -f ]] && grep -q '^delete rule ip nat prerouting handle ' "$2"; then
  { cat "$2"; echo 'deliberately invalid transaction'; } | /usr/sbin/nft -f -
else
  exec /usr/sbin/nft "$@"
fi
""")
        wrapper.chmod(0o755)
        env = dict(self.env, PATH=f"{wrapper_dir}:{os.environ['PATH']}")
        self.assertNotEqual(self.script("repair", env=env, check=False).returncode, 0)
        self.assertEqual(self.conf.read_text(), original)
        self.assertEqual(run("nft", "-a", "-s", "list", "ruleset").stdout, before)

    def test_historical_migration_does_not_delete_concurrent_nat_additions(self):
        for addition in ("docker-chain", "old-chain-rule"):
            with self.subTest(addition=addition):
                self.historical()
                original = self.conf.read_text()
                run("nft", "-f", str(self.conf))
                run(str(DOCKER_SETUP))
                wrapper_dir = self.tmp / addition
                wrapper_dir.mkdir()
                mutation = ("/usr/sbin/nft add chain ip nat DOCKER" if addition == "docker-chain" else
                            "/usr/sbin/nft add rule ip nat prerouting tcp dport 29999 dnat to 192.0.2.1:80")
                wrapper = wrapper_dir / "nft"
                wrapper.write_text(f"""#!/bin/bash
if [[ "$1" == -f ]] && grep -q '^delete rule ip nat prerouting handle ' "$2"; then
  {mutation}
fi
exec /usr/sbin/nft "$@"
""")
                wrapper.chmod(0o755)
                env = dict(self.env, PATH=f"{wrapper_dir}:{os.environ['PATH']}")
                result = self.script("repair", env=env, check=False)
                if addition == "docker-chain":
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    run("nft", "list", "chain", "ip", "nat", "DOCKER")
                    self.assertNotIn("dnat to", run("nft", "list", "chain", "ip", "nat", "prerouting").stdout)
                else:
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    old = run("nft", "list", "chain", "ip", "nat", "prerouting").stdout
                    self.assertNotIn("tcp dport 29595", old)
                    self.assertNotIn("udp dport 29595", old)
                    self.assertIn("tcp dport 29999", old)

    def test_recover_runtime_only_managed_table(self):
        self.legacy(True)
        run("nft", "-f", str(self.conf))
        self.conf.unlink()
        self.script("repair")
        self.assertIn("# RULE tcp 29595", self.conf.read_text())
        self.assertIn("table ip nft_mgr_nat", next(self.tmp.glob("*.bak.*")).read_text())

    def test_corrupt_or_foreign_config_is_not_replaced(self):
        for content in ("# RULE tcp nope 209.209.59.174 19595\n", "table inet other { }\n",
                        "# RULE tcp 29595 209.209.59.174 19595\n# RULE tcp 29595 192.0.2.1 80\n"):
            self.conf.write_text(content)
            before = run("nft", "-s", "list", "ruleset").stdout
            result = self.script("repair", check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.conf.read_text(), content)
            self.assertEqual(run("nft", "-s", "list", "ruleset").stdout, before)
            self.assertFalse(list(self.tmp.glob("*.bak.*")))

    def test_unsupported_legacy_rule_is_not_silently_broadened(self):
        self.legacy()
        self.conf.write_text(self.conf.read_text().replace("tcp dport", "ip saddr 198.51.100.0/24 tcp dport"))
        content = self.conf.read_text()
        self.assertNotEqual(self.script("repair", check=False).returncode, 0)
        self.assertEqual(self.conf.read_text(), content)
        compact = "table ip nft_mgr_nat { chain prerouting { tcp dport 29595 dnat to 209.209.59.174:19595; } }\n"
        self.conf.write_text(compact)
        self.assertNotEqual(self.script("repair", check=False).returncode, 0)
        self.assertEqual(self.conf.read_text(), compact)

    def test_mixed_managed_and_unrelated_tables_are_not_overwritten(self):
        self.legacy()
        content = self.conf.read_text() + "table inet unrelated { }\n"
        self.conf.write_text(content)
        self.assertNotEqual(self.script("repair", check=False).returncode, 0)
        self.assertEqual(self.conf.read_text(), content)

    def test_restore_refuses_inconsistent_saved_records(self):
        self.metadata()
        self.script("apply")
        original = self.conf.read_text()
        before = run("nft", "-as", "list", "ruleset").stdout
        for changed in (original.replace("# RULE udp 29595", "# RULE udp 29596"),
                        original.replace('comment "nft.sh TCP_MSS 0"', ''),
                        original.replace("# RULE tcp", "# removed tcp")):
            with self.subTest():
                self.conf.write_text(changed)
                self.assertNotEqual(self.script("restore", check=False).returncode, 0)
                self.assertEqual(self.conf.read_text(), changed)
                self.assertEqual(run("nft", "-as", "list", "ruleset").stdout, before)

    def test_po0_imports_scoped_split_rules_without_changing_docker(self):
        before = run("nft", "-as", "list", "table", "ip", "filter").stdout
        self.conf.write_text("define RELAY_LAN_IP = 10.88.2.1\ndefine TCP_MSS = 1320\n"
                             "# RULE tcp 29595 10.88.2.2 19595\n")
        self.conf.chmod(0o600)
        run("bash", str(PO0), "apply", env=self.env)
        # Revision 20d27c3 used a redundant protocol qualifier in both NAT chains.
        self.conf.write_text(self.conf.read_text().replace("tcp dport", "meta l4proto tcp tcp dport"))
        run("bash", str(PO0), "add", "29595", "udp", "10.88.2.2:19595", "-y", env=self.env)
        self.assertIn("meta l4proto { tcp, udp } th dport 29595", self.conf.read_text())
        self.assertIn("maxseg size set 1320", run("nft", "list", "table", "ip", "nft_po0_filter").stdout)
        run("bash", str(PO0), "set-mss", "0", env=self.env)
        self.assertNotIn("maxseg", run("nft", "list", "table", "ip", "nft_po0_filter").stdout)
        self.assertEqual(run("nft", "list", "table", "ip", "nft_po0_nat").stdout.count("dnat to"), 1)
        self.assertEqual(run("nft", "-as", "list", "table", "ip", "filter").stdout, before)
        self.assertEqual(self.conf.stat().st_mode & 0o777, 0o600)

    def test_po0_staging_failure_does_not_touch_live_tables(self):
        before = run("nft", "-as", "list", "ruleset").stdout
        env = dict(self.env, NFT_CONF=str(self.tmp / "missing" / "nftables.conf"))
        result = run("bash", str(PO0), "set-ip", "10.88.2.1", env=env, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(run("nft", "-as", "list", "ruleset").stdout, before)

    def test_po0_rejects_corrupt_config_before_applying(self):
        run("bash", str(PO0), "set-ip", "10.88.2.1", env=self.env)
        run("bash", str(PO0), "add", "29595", "10.88.2.2:19595", "-y", env=self.env)
        original = self.conf.read_text()
        before = run("nft", "-as", "list", "ruleset").stdout
        for changed in (original.replace("# RULE tcp 29595", "# RULE tcp invalid"),
                        original.replace("# RULE udp 29595", "# RULE udp 29596"),
                        original.replace("define TCP_MSS = 1452", "define TCP_MSS = 1452oops"),
                        original + "define RELAY_LAN_IP = 10.88.2.99\n",
                        original + "# RULE tcp 29595 192.0.2.1 80\n",
                        original.replace("snat to $RELAY_LAN_IP", "masquerade"),
                        original + "table inet other { }\n"):
            with self.subTest():
                self.conf.write_text(changed)
                result = run("bash", str(PO0), "apply", env=self.env, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.conf.read_text(), changed)
                self.assertEqual(run("nft", "-as", "list", "ruleset").stdout, before)

    def test_po0_failed_replacement_keeps_nat_and_mss_working(self):
        self.network()
        run("nft", "delete", "table", "ip", "filter")
        run("bash", str(PO0), "set-ip", "10.88.2.1", env=self.env)
        run("bash", str(PO0), "add", "29595", "10.88.2.2:19595", "-y", env=self.env)
        saved = self.conf.read_bytes()
        before = run("nft", "-as", "list", "ruleset").stdout
        wrapper = self.tmp / "nft"
        wrapper.write_text("""#!/bin/bash
if [[ "$1" == -f ]]; then
  { cat "$2"; echo 'deliberately invalid transaction'; } | /usr/sbin/nft -f -
else
  exec /usr/sbin/nft "$@"
fi
""")
        wrapper.chmod(0o755)
        env = dict(self.env, PATH=f"{self.tmp}:{os.environ['PATH']}")
        result = run("bash", str(PO0), "set-mss", "1320", env=env, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.conf.read_bytes(), saved)
        self.assertFalse(list(self.tmp.glob("nftables.conf.new.*")))
        self.assertEqual(run("nft", "-as", "list", "ruleset").stdout, before)
        self.probe("tcp")
        self.probe("udp")

    def test_failed_nat_replacement_leaves_running_table_intact(self):
        self.metadata()
        self.script("apply")
        before = run("nft", "-a", "-s", "list", "table", "ip", "nft_mgr_nat").stdout
        before_filter = run("nft", "-a", "-s", "list", "table", "ip", "filter").stdout
        self.metadata(remote=19596)
        wrapper_dir = self.tmp / "bin"
        wrapper_dir.mkdir()
        wrapper = wrapper_dir / "nft"
        wrapper.write_text("""#!/bin/bash
if [[ "$1" == -f ]] && grep -q '^delete table ip nft_mgr_nat' "$2"; then
  { cat "$2"; echo 'deliberately invalid transaction'; } | /usr/sbin/nft -f -
else
  exec /usr/sbin/nft "$@"
fi
""")
        wrapper.chmod(0o755)
        env = dict(self.env, PATH=f"{wrapper_dir}:{os.environ['PATH']}")
        self.assertNotEqual(self.script("apply", env=env, check=False).returncode, 0)
        self.assertEqual(run("nft", "-a", "-s", "list", "table", "ip", "nft_mgr_nat").stdout, before)
        self.assertEqual(run("nft", "-a", "-s", "list", "table", "ip", "filter").stdout, before_filter)

    def test_concurrent_manual_and_docker_restore_are_serialized(self):
        self.metadata()
        self.script("repair")
        workers = [subprocess.Popen(["bash", str(SCRIPT), mode], env=self.env, text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                   for mode in ("apply", "restore-docker", "apply", "restore-docker")]
        for worker in workers:
            output, error = worker.communicate(timeout=30)
            self.assertEqual(worker.returncode, 0, output + error)
        self.assert_single_jump()
        self.assert_drop()

    def test_missing_saved_rules_fail_closed(self):
        self.metadata()
        self.script("repair")
        self.conf.unlink()
        before = run("nft", "-a", "-s", "list", "ruleset").stdout
        self.assertNotEqual(self.script("restore-docker", check=False).returncode, 0)
        self.assertEqual(run("nft", "-a", "-s", "list", "ruleset").stdout, before)

    def test_idempotent_restore_and_last_rule_deletion(self):
        self.metadata()
        self.script("repair")
        for _ in range(2):
            self.script("restore")
            self.script("restore-docker")
            self.assert_single_jump()
        self.script("del", "1", "-y")
        self.script("del", "1", "-y")
        self.script("restore-docker")
        self.assertNotIn("nft_sh_managed_forward_jump", run("nft", "list", "chain", "ip", "filter", "DOCKER-USER").stdout)
        self.assertNotEqual(run("nft", "list", "chain", "ip", "filter", "nft_mgr_forward", check=False).returncode, 0)
        self.assert_drop()

    def test_docker_service_restart_restores_filter_without_replacing_nat(self):
        self.metadata()
        self.script("repair")
        run("systemd-analyze", "verify", str(UNIT_DIR / "docker.service"), str(UNIT_DIR / "nft-forward.service"))
        run("systemctl", "start", "docker.service")
        self.assert_single_jump()
        before = run("nft", "-a", "-s", "list", "table", "ip", "nft_mgr_nat").stdout
        run("systemctl", "restart", "docker.service")
        self.assert_single_jump()
        self.assertEqual(run("nft", "-a", "-s", "list", "table", "ip", "nft_mgr_nat").stdout, before)
        self.assert_drop()

    def test_boot_restore_without_docker_then_docker_start(self):
        self.metadata()
        self.script("repair")
        # Reproduce a fresh kernel at boot: no NAT and no Docker chains yet.
        run("nft", "flush", "ruleset")
        run("systemctl", "start", "nft-forward.service")
        self.assertIn("29595", run("nft", "list", "table", "ip", "nft_mgr_nat").stdout)
        run("systemctl", "start", "docker.service")
        self.assert_single_jump()
        self.assert_drop()

    def test_systemd_paths_with_spaces_percent_and_dollar(self):
        special = self.tmp / "rules % dollar$"
        special.mkdir()
        self.conf = special / "nftables.conf"
        self.env.update(NFT_CONF=str(self.conf), NFTMGR_LOCK_FILE=str(special / "lock"),
                        SYSCTL_FILE=str(special / "sysctl.conf"), NFTMGR_INSTALL_PATH=str(special / "installed"))
        self.metadata()
        self.script("repair")
        run("nft", "flush", "ruleset")
        run("systemctl", "start", "docker.service")
        self.assert_single_jump()
        self.assert_drop()

    def network(self):
        for ns in ("nft-client", "nft-server"):
            run("ip", "netns", "add", ns)
            run("ip", "-n", ns, "link", "set", "lo", "up")
        for side, subnet in (("client", 1), ("server", 2)):
            router, peer = f"r-{side}", f"p-{side}"
            run("ip", "link", "add", router, "type", "veth", "peer", "name", peer)
            run("ip", "link", "set", peer, "netns", f"nft-{side}")
            run("ip", "addr", "add", f"10.88.{subnet}.1/24", "dev", router)
            run("ip", "link", "set", router, "up")
            run("ip", "-n", f"nft-{side}", "addr", "add", f"10.88.{subnet}.2/24", "dev", peer)
            run("ip", "-n", f"nft-{side}", "link", "set", peer, "up")
            run("ip", "-n", f"nft-{side}", "route", "add", "default", "via", f"10.88.{subnet}.1")
        self.server = subprocess.Popen(["ip", "netns", "exec", "nft-server", "python3", "-u", "-c", """
import socketserver, threading
class TCP(socketserver.BaseRequestHandler):
 def handle(self): self.request.sendall(self.request.recv(100) + self.client_address[0].encode())
class UDP(socketserver.BaseRequestHandler):
 def handle(self): self.request[1].sendto(self.request[0] + self.client_address[0].encode(), self.client_address)
tcp = socketserver.ThreadingTCPServer(('0.0.0.0', 19595), TCP)
udp = socketserver.ThreadingUDPServer(('0.0.0.0', 19595), UDP)
threading.Thread(target=tcp.serve_forever, daemon=True).start()
print('ready', flush=True)
udp.serve_forever()
"""], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(self.server.stdout.readline().strip(), "ready")

    def probe(self, proto, host="10.88.1.1", port=29595, success=True, peer="10.88.2.1"):
        code = f"""import socket
s=socket.socket(socket.AF_INET, socket.SOCK_{'STREAM' if proto == 'tcp' else 'DGRAM'})
s.settimeout(0.6)
s.connect(({host!r}, {port}))
s.send(b'hello')
print(s.recv(100).decode())
"""
        result = run("ip", "netns", "exec", "nft-client", "python3", "-c", code, check=False)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        if success:
            self.assertEqual(result.stdout.strip(), f"hello{peer}")

    def test_only_local_managed_dnat_gets_masquerade(self):
        self.network()
        run("nft", "delete", "table", "ip", "filter")
        self.script("add", "29595", "10.88.2.2:19595", "-y")
        for proto in ("tcp", "udp"):
            self.probe(proto)
            with self.subTest(transit=proto):
                self.probe(proto, host="10.88.2.2", success=False)  # transit to an unopened port
            with self.subTest(direct=proto):
                self.probe(proto, host="10.88.2.2", port=19595, peer="10.88.1.2")

        # A different firewall can DNAT the same port to the very same backend.
        run("nft", "-f", "-", input="""table ip other {
 chain pre {
  type nat hook prerouting priority -101; policy accept;
  ip daddr 10.88.2.99 tcp dport 29595 dnat to 10.88.2.2:19595
 }
}
""")
        self.probe("tcp", host="10.88.2.99", peer="10.88.1.2")
        run(str(DOCKER_SETUP))
        self.script("restore-docker")
        self.probe("tcp")
        self.probe("tcp", host="10.88.2.99", success=False)

    def test_docker_user_deny_precedes_managed_jump(self):
        self.network()
        self.metadata(target="10.88.2.2")
        for terminal_return in (True, False):
            with self.subTest(terminal_return=terminal_return):
                run(str(DOCKER_SETUP))
                if not terminal_return:
                    run("iptables-nft", "-F", "DOCKER-USER")
                run("iptables-nft", "-I", "DOCKER-USER", "1", "-s", "10.88.1.2", "-p", "tcp", "-j", "DROP")
                self.script("apply")
                self.script("restore-docker")
                self.assert_single_jump()
                self.probe("udp")
                self.probe("tcp", success=False)
                self.assert_drop()

    def test_non_docker_drop_chains_only_allow_managed_flows(self):
        self.network()
        run("nft", "delete", "table", "ip", "filter")
        run("iptables-nft", "-P", "FORWARD", "DROP")
        run("nft", "add", "table", "inet", "filter")
        run("nft", "add", "chain", "inet", "filter", "forward", "{ type filter hook forward priority 0; policy drop; }")
        self.metadata(target="10.88.2.2")
        self.script("apply")
        self.script("restore")
        self.probe("tcp")
        self.probe("udp")
        self.probe("tcp", host="10.88.2.2", port=19595, success=False)
        run("nft", "add", "rule", "inet", "filter", "forward", "tcp", "dport", "19595", "drop")
        self.script("apply")
        self.probe("tcp", success=False)
        self.probe("udp")
        self.assert_drop()
        self.script("del", "1", "-y")
        self.script("del", "1", "-y")
        for family in ("ip", "inet"):
            rules = run("nft", "-s", "list", "table", family, "filter").stdout
            self.assertIn("policy drop", rules)
            self.assertNotIn("nft_mgr_forward", rules)
        self.assertIn("tcp dport 19595 drop", rules)

    def test_custom_drop_chain_is_reported_but_not_modified(self):
        run("nft", "add", "table", "inet", "site")
        run("nft", "add", "chain", "inet", "site", "guard_forward", "{ type filter hook forward priority 5; policy drop; }")
        before = run("nft", "-as", "list", "table", "inet", "site").stdout
        self.metadata()
        self.assertIn("inet site guard_forward", self.script("apply").stderr)
        self.assertEqual(run("nft", "-as", "list", "table", "inet", "site").stdout, before)

    def test_foreign_rule_in_managed_chain_stops_nat_and_filter_update(self):
        self.metadata()
        self.script("apply")
        run("nft", "add", "rule", "ip", "filter", "nft_mgr_forward", "tcp", "dport", "443", "drop")
        before = run("nft", "-as", "list", "ruleset").stdout
        saved = self.conf.read_bytes()
        self.assertNotEqual(self.script("del", "1", "-y", check=False).returncode, 0)
        self.assertEqual(self.conf.read_bytes(), saved)
        self.assertEqual(run("nft", "-as", "list", "ruleset").stdout, before)

    def test_optional_mss_is_scoped_bidirectional_and_recoverable(self):
        self.network()
        run("nft", "delete", "table", "ip", "filter")
        run("nft", "-f", "-", input="""table ip observe {
 chain forward {
  type filter hook forward priority -140; policy accept;
  ct direction original tcp flags syn tcp option maxseg size 1320 counter
  ct direction reply tcp flags syn tcp option maxseg size 1320 counter
  ct direction original tcp flags syn tcp option maxseg size 1200 counter
 }
}
""")

        def observed():
            data = json.loads(run("nft", "-j", "list", "chain", "ip", "observe", "forward").stdout)
            return [expr["counter"]["packets"] for item in data["nftables"] if "rule" in item
                    for expr in item["rule"]["expr"] if "counter" in expr]

        self.metadata(target="10.88.2.2", source="10.88.1.2")
        self.script("apply")
        self.assertNotIn("maxseg", self.conf.read_text())
        for value in ("535", "9001", "bad"):
            self.assertNotEqual(self.script("set-mss", value, check=False).returncode, 0)
        self.script("set-mss", "1320")
        self.script("add", "29596", "udp", "10.88.2.2:19595", "-y")
        self.script("restore")
        saved = self.conf.read_text()
        self.conf.unlink()
        self.script("repair")
        self.assertEqual(self.conf.read_text(), saved)
        self.probe("tcp")
        self.probe("udp")
        self.probe("tcp", host="10.88.2.2", port=19595, peer="10.88.1.2")
        self.assertEqual(observed(), [1, 1, 0])
        run("ip", "-n", "nft-client", "route", "add", "10.88.1.1/32", "dev", "p-client", "advmss", "1200")
        self.probe("tcp")
        self.assertEqual(observed(), [1, 2, 1])
        self.script("set-mss", "0")
        self.probe("tcp")
        self.assertEqual(observed(), [1, 2, 2])
        run("nft", "add", "rule", "ip", "nft_mgr_nat", "postrouting", "counter")
        self.conf.unlink()
        self.assertNotEqual(self.script("repair", check=False).returncode, 0)
        self.assertFalse(self.conf.exists())

    def test_tcp_udp_forward_and_reply_with_drop_policy(self):
        self.network()
        self.metadata(target="10.88.2.2")
        self.script("apply")  # Reproduce missing filter rules, then restore them.
        run(str(DOCKER_SETUP))
        self.probe("tcp", success=False)
        self.probe("udp", success=False)
        self.script("repair")
        self.probe("tcp")
        self.probe("udp")
        # A direct routed flow to the same backend is outside our DNAT mapping.
        self.probe("tcp", host="10.88.2.2", port=19595, success=False)
        self.assert_drop()

    def test_source_restriction_and_unrelated_original_port_stay_blocked(self):
        self.network()
        self.metadata(target="10.88.2.2", source="10.88.1.2")
        self.script("repair")
        self.probe("tcp")
        self.probe("udp")
        run("nft", "add", "rule", "ip", "nft_mgr_nat", "prerouting", "tcp", "dport", "29999",
            "dnat", "to", "10.88.2.2:19595")
        self.probe("tcp", port=29999, success=False)
        self.metadata(target="10.88.2.2", source="10.88.1.99")
        self.script("apply")
        self.probe("tcp", success=False)
        self.probe("udp", success=False)
        self.assert_drop()

    def pending_command(self, *args):
        worker = subprocess.Popen(["bash", str(SCRIPT), *args], env=self.env, text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  start_new_session=True)
        self.addCleanup(self.finish_pending, worker)
        with selectors.DefaultSelector() as selector:
            selector.register(worker.stdout, selectors.EVENT_READ)
            self.assertTrue(selector.select(timeout=5), "Command did not reach confirmation")
        self.assertIn("rule:", worker.stdout.readline())
        return worker

    @staticmethod
    def finish_pending(worker):
        try:
            os.killpg(worker.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        worker.communicate(timeout=5)

    def test_pending_confirmation_does_not_block_docker_recovery(self):
        self.metadata()
        self.script("repair")
        for args in (("add", "29596", "tcp", "209.209.59.174:19595"), ("del", "1")):
            with self.subTest(args=args):
                worker = self.pending_command(*args)
                run(str(DOCKER_SETUP))
                self.script("restore-docker")
                self.assert_single_jump()
                worker.communicate("n\n", timeout=5)
                self.assertNotEqual(worker.returncode, 0)
        self.assert_drop()

    def test_confirmed_changes_reload_current_records(self):
        self.metadata()
        self.script("repair")
        worker = self.pending_command("add", "29596", "tcp", "209.209.59.174:19595")
        result = self.script("add", "29597", "tcp", "209.209.59.174:19595", "-y")
        self.assertNotIn("repair", result.stderr)
        output, error = worker.communicate("y\n", timeout=5)
        self.assertEqual(worker.returncode, 0, output + error)
        self.assertIn("# RULE tcp 29597", self.conf.read_text())
        self.assertIn("# RULE tcp 29596", self.conf.read_text())
        # The confirmed third record must remain the target after IDs shift.
        worker = self.pending_command("del", "3")
        self.script("del", "1", "-y")
        output, error = worker.communicate("y\n", timeout=5)
        self.assertEqual(worker.returncode, 0, output + error)
        self.assertNotIn("# RULE tcp 29597", self.conf.read_text())
        self.assertIn("# RULE tcp 29596", self.conf.read_text())
        self.assertIn("# RULE udp 29595", self.conf.read_text())


def boot_cycle(phase):
    """Two phases, separated by docker restart, exercise actual systemd boot."""
    require_container()
    root = Path("/var/tmp/nft-boot-cycle")
    conf = root / "nftables.conf"
    if phase == "--prepare-reboot":
        run("systemctl", "stop", "docker.service", "nft-forward.service", check=False)
        configure_docker_fixture()
        root.mkdir(exist_ok=True)
        conf.write_text("# RULE tcp 29595 10.88.2.2 19595\n# RULE udp 29595 10.88.2.2 19595\n")
        env = dict(os.environ, NFT_CONF=str(conf), SYSCTL_FILE=str(root / "sysctl.conf"),
                   NFTMGR_INSTALL_PATH=str(root / "installed"), NFTMGR_LOCK_FILE=str(root / "lock"))
        run("bash", str(SCRIPT), "repair", env=env)
        run("systemctl", "enable", "docker.service")
        run("systemctl", "start", "docker.service")
        (root / "pid1-start").write_text(Path("/proc/1/stat").read_text().split()[21])
        print("Boot fixture installed. Restart this test container, then run --verify-reboot.")
    else:
        assert (root / "pid1-start").read_text() != Path("/proc/1/stat").read_text().split()[21]
        # docker restart returns before systemd has finished its boot jobs.
        run("systemctl", "is-system-running", "--wait", check=False)
        run("systemctl", "is-active", "nft-forward.service", "docker.service")
        case = ForwardingTests()
        case.server = None
        try:
            case.assert_drop()
            case.assert_single_jump()
            case.network()
            case.probe("tcp")
            case.probe("udp")
        finally:
            if case.server:
                case.server.terminate()
                case.server.wait(timeout=5)
                case.server.stdout.close()
                case.server.stderr.close()
            for ns in ("nft-client", "nft-server"):
                run("ip", "netns", "del", ns, check=False)
            for device in ("r-client", "r-server"):
                run("ip", "link", "del", device, check=False)
        print("PASS: fresh container boot restored NAT, Docker rules and TCP/UDP replies; FORWARD remains DROP.")


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] in ("--prepare-reboot", "--verify-reboot"):
        boot_cycle(sys.argv[1])
    else:
        unittest.main()
