import json
import os
import tempfile
import unittest

from honeypot import (
    DEVICE_PROFILES,
    StatefulDeviceEmulator,
    classify_command,
    run_simulation,
)


class TestLLMIoTHoneypot(unittest.TestCase):
    def setUp(self):
        self.log_file = tempfile.NamedTemporaryFile(delete=False, suffix=".jsonl").name

    def tearDown(self):
        if os.path.exists(self.log_file):
            os.remove(self.log_file)

    def test_all_device_profiles_initialize(self):
        for profile in DEVICE_PROFILES:
            emu = StatefulDeviceEmulator(profile=profile)
            self.assertIn("Linux", emu.execute("uname -a"))
            self.assertEqual(emu.execute("whoami"), "root")

    def test_stateful_filesystem_navigation_and_downloads(self):
        emu = StatefulDeviceEmulator(profile="industrial_plc")
        self.assertEqual(emu.execute("pwd"), "/root")
        emu.execute("cd /opt/plc")
        self.assertEqual(emu.execute("pwd"), "/opt/plc")
        self.assertIn("config.json", emu.execute("ls"))
        self.assertIn("safety_interlock", emu.execute("cat config.json"))
        out = emu.execute("fetch https://updates.example.invalid/update.bin")
        self.assertIn("update.bin", out)
        self.assertIn("https://updates.example.invalid/update.bin", emu.captured_downloads)

    def test_mitre_ttp_classification_and_iocs(self):
        techs, iocs, risk = classify_command("fetch https://updates.example.invalid/pkg.bin")
        ids = {t["id"] for t in techs}
        self.assertIn("T1105", ids)
        self.assertEqual(iocs["urls"], ["https://updates.example.invalid/pkg.bin"])
        self.assertGreaterEqual(risk, 0.8)

        techs_ics, iocs_ics, risk_ics = classify_command("mbpoll -m tcp 10.20.30.15 modbus")
        self.assertIn("T0855", {t["id"] for t in techs_ics})
        self.assertEqual(iocs_ics["ips"], ["10.20.30.15"])
        self.assertGreaterEqual(risk_ics, 0.9)

    def test_session_logging_and_summary(self):
        summary = run_simulation("mqtt_gateway", log_file=self.log_file)
        self.assertEqual(summary["profile"], "mqtt_gateway")
        self.assertEqual(summary["commands_count"], 7)
        self.assertIn("T0846", summary["mitre_techniques"])
        self.assertIn("T1105", summary["mitre_techniques"])
        self.assertEqual(len(summary["captured_urls"]), 1)

        with open(self.log_file, "r", encoding="utf-8") as f:
            lines = [json.loads(line) for line in f if line.strip()]
        self.assertEqual(len(lines), 7)

    def test_invalid_profile_raises(self):
        with self.assertRaises(ValueError):
            StatefulDeviceEmulator(profile="nonexistent_device")


if __name__ == "__main__":
    unittest.main()
