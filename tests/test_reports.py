from pathlib import Path
import unittest

import test_annexes


class ScanReportTests(unittest.TestCase):
    setUp = test_annexes.ManagementTests.setUp
    run_command = test_annexes.ManagementTests.run_command

    def test_webenum_report_command_is_removed(self):
        result = self.run_command("webenum-report", str(self.home))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid choice: 'webenum-report'", result.stderr)

    def test_scan_report_target_prints_available_scans_and_notes_missing(self):
        project = self.root / "demo"
        scans_dir = project / "recon" / "192.0.2.10" / "scans"
        scans_dir.mkdir(parents=True)
        self.current.symlink_to(project, target_is_directory=True)

        (scans_dir / "detailed.xml").write_text(
            """<nmaprun>
              <host>
                <address addr="192.0.2.10" addrtype="ipv4"/>
                <ports>
                  <port protocol="tcp" portid="80">
                    <state state="open"/>
                    <service name="http" method="probed" product="nginx" version="1.24"/>
                  </port>
                </ports>
              </host>
              <runstats><finished exit="success"/></runstats>
            </nmaprun>""",
            encoding="utf-8",
        )
        (scans_dir / "whatweb.txt").write_text("http://192.0.2.10 [200 OK]\n", encoding="utf-8")
        (scans_dir / "gobuster_anx.txt").touch()
        (scans_dir / "nfs_shares.txt").write_text("/srv/share *\n", encoding="utf-8")

        result = self.run_command(
            "--base-dir", str(self.root), "--current-link", str(self.current),
            "scan-report", "192.0.2.10",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Not available: Nmap fullscan (fullscan.xml), Nmap UDP (udp-100.xml), Enum4linux (enum4linux.json), WAFW00F (wafw00f.txt)", result.stdout)
        self.assertIn("nginx 1.24", result.stdout)
        self.assertIn("━━ WhatWeb (whatweb.txt) ━━", result.stdout)
        self.assertIn("http://192.0.2.10 [200 OK]", result.stdout)
        self.assertIn("━━ Gobuster (gobuster_anx.txt) ━━", result.stdout)
        self.assertIn("/srv/share *", result.stdout)

    def test_scan_report_directory_ignores_old_sidecars_and_fullscan_fallback(self):
        scans_dir = self.home / "scans"
        scans_dir.mkdir()
        (scans_dir / "fullscan.xml").write_text(
            """<nmaprun>
              <host>
                <address addr="192.0.2.20" addrtype="ipv4"/>
                <ports><port protocol="tcp" portid="22"><state state="open"/></port></ports>
              </host>
              <runstats><finished exit="success"/></runstats>
            </nmaprun>""",
            encoding="utf-8",
        )
        (scans_dir / "udp-100.xml").write_text(
            """<nmaprun>
              <host>
                <address addr="192.0.2.20" addrtype="ipv4"/>
                <ports><port protocol="udp" portid="161"><state state="open"/></port></ports>
              </host>
              <runstats><finished exit="success"/></runstats>
            </nmaprun>""",
            encoding="utf-8",
        )
        (scans_dir / "wafw00f.txt").write_text("No WAF detected\n", encoding="utf-8")
        (scans_dir / "wafw00f.txt.exit").write_text("invalid\n", encoding="utf-8")

        result = self.run_command("scan-report", str(scans_dir))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(".exit", result.stdout)
        self.assertNotIn("EXIT CODE", result.stdout)
        self.assertIn("22/tcp", result.stdout)
        self.assertIn("161/udp", result.stdout)
        self.assertIn("No WAF detected", result.stdout)

    def test_host_metadata_and_redirects_appear_above_port_table(self):
        report = self.home / "scan.xml"
        report.write_text(
            """<nmaprun>
              <host>
                <address addr="192.0.2.10" addrtype="ipv4"/>
                <hostnames><hostname name="workstation.example.test" type="PTR"/></hostnames>
                <os><osmatch name="Microsoft Windows Server" accuracy="93"/></os>
                <ports>
                  <port protocol="tcp" portid="80">
                    <state state="open"/>
                    <script id="http-title">
                      <elem key="redirect_url">https://workstation.example.test/</elem>
                      <elem key="status">301</elem>
                    </script>
                    <script id="http-headers" output="Location: https://workstation.example.test/"/>
                  </port>
                  <port protocol="tcp" portid="8080">
                    <state state="open"/>
                    <script id="http-title" output="Did not follow redirect to /portal"/>
                  </port>
                  <port protocol="tcp" portid="3389">
                    <state state="open"/>
                    <script id="rdp-ntlm-info">
                      <elem key="DNS_Computer_Name">workstation.example.test</elem>
                      <elem key="Product_Version">10.0.20348</elem>
                    </script>
                  </port>
                </ports>
                <hostscript>
                  <script id="smb-os-discovery" output="OS: Windows Server&#10;FQDN: workstation.example.test"/>
                  <script id="smb2-security-mode">
                    <table key="3.1.1"><elem>Message signing enabled and required</elem></table>
                  </script>
                  <script id="smb-protocols"><table key="dialects">
                    <elem>2.1.0</elem><elem>3.1.1</elem>
                  </table></script>
                  <script id="clock-skew" output="mean: -13s, deviation: 12s, median: -6s"/>
                </hostscript>
              </host>
              <runstats><finished exit="success"/></runstats>
            </nmaprun>""",
            encoding="utf-8",
        )

        result = self.run_command("scan-report", str(report))
        self.assertEqual(result.returncode, 0, result.stderr)
        summary, table = result.stdout.split("PORT/PROTO", 1)
        for expected in (
            "Host 192.0.2.10",
            "FQDN: workstation.example.test",
            "Nmap OS fingerprint (93% accuracy): Microsoft Windows Server",
            "Windows version (NTLM): 10.0.20348",
            "SMB OS: Windows Server",
            "SMB signing (3.1.1): Message signing enabled and required",
            "SMB dialects: 2.1.0, 3.1.1",
            "Clock skew: mean: -13s, deviation: 12s, median: -6s",
            "HTTP redirect (301) on 80/tcp: https://workstation.example.test/",
            "HTTP redirect on 8080/tcp: /portal",
        ):
            self.assertIn(expected, summary)
        self.assertEqual(summary.count("https://workstation.example.test/"), 1)
        self.assertIn("3389/tcp", table)
        self.assertNotIn("\x1b", result.stdout)

    def test_saved_report_formats(self):
        from annexes.reports import write_scan_reports

        scans = self.home / "scans"
        scans.mkdir()
        (scans / "enum4linux.json").write_text("{}")
        (scans / "enum4linux.yaml").write_text("duplicate: hidden")
        (scans / "whatweb.txt").write_text("\x1b[31m<script>example</script>\x1b[0m\t  \n\t")
        log, page = write_scan_reports(scans, self.home)
        text = log.read_text()
        self.assertIn("<script>example</script>\n", text)
        self.assertIn("&lt;script&gt;example&lt;/script&gt;", page.read_text())
        for content in (text, page.read_text()):
            self.assertNotIn("duplicate: hidden", content)
            self.assertNotIn("\x1b", content)
            self.assertEqual(content.count("Enum4linux Summary"), 1)
