"""
LLM IoT Honeypot — Multi-Profile Stateful Device Emulator & Telemetry Engine.

Provides:
  - Stateful BusyBox virtual filesystem across 4 IoT/ICS device profiles
    (smart_camera, industrial_plc, smart_router, mqtt_gateway)
  - MITRE ATT&CK for ICS / Enterprise telemetry tagging & IOC extraction
  - Async TCP banner/shell listener (--live) and deterministic simulation (--simulate)
  - Optional OpenAI-compatible / Ollama HTTP backend with deterministic fallback
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import posixpath
import re
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("llm-iot-honeypot")


DEVICE_PROFILES: Dict[str, Dict[str, Any]] = {
    "smart_camera": {
        "hostname": "ipcam-hi3518",
        "banner": "HiLinux IP-Camera BusyBox v1.24.2 (armv7l)\r\nlogin: ",
        "uname": "Linux ipcam-hi3518 3.18.31 #1 SMP PREEMPT armv7l GNU/Linux",
        "ip": "192.168.1.42",
        "ports": ["23/tcp telnet", "554/tcp rtsp", "80/tcp http", "8899/tcp onvif"],
        "files": {
            "/etc/device_users": "root:x:0:0:root:/root:/bin/sh\nadmin:x:1000:1000:admin:/home/admin:/bin/sh\n",
            "/etc/camera.conf": "rtsp_port=554\nonvif_enabled=true\nadmin_user=admin\nstream_key=DECOY_CAM_KEY_991\n",
            "/root/README.txt": "Hi3518E Embedded Firmware Build 2.4.1\n",
        },
    },
    "industrial_plc": {
        "hostname": "plc-s7-edge01",
        "banner": "Industrial Edge PLC Gateway (Modbus/OPC-UA) v4.2\r\nlogin: ",
        "uname": "Linux plc-s7-edge01 4.19.94-rt38 #1 SMP PREEMPT RT armv7l GNU/Linux",
        "ip": "10.20.30.15",
        "ports": ["502/tcp modbus", "4840/tcp opcua", "22/tcp ssh", "443/tcp https"],
        "files": {
            "/etc/device_users": "root:x:0:0:root:/root:/bin/sh\noperator:x:1001:1001:SCADA Operator:/home/operator:/bin/sh\n",
            "/opt/plc/config.json": json.dumps(
                {"modbus_unit_id": 1, "safety_interlock": "ENABLED", "opcua_endpoint": "opc.tcp://10.20.30.15:4840"},
                indent=2,
            ) + "\n",
            "/var/log/plc.log": "2026-12-01T08:00:00Z INFO Turbine valve setpoint nominal (42.5 PSI)\n",
        },
    },
    "smart_router": {
        "hostname": "openwrt-gw01",
        "banner": "OpenWrt 22.03.5 BusyBox v1.35.0\r\nlogin: ",
        "uname": "Linux openwrt-gw01 5.10.176 #0 SMP mips GNU/Linux",
        "ip": "192.168.1.1",
        "ports": ["22/tcp ssh", "53/udp dns", "80/tcp http", "1900/udp upnp"],
        "files": {
            "/etc/device_users": "root:x:0:0:root:/root:/bin/ash\ndnsmasq:x:453:453:dnsmasq:/var:/bin/false\n",
            "/etc/config/wireless": "config wifi-iface 'default_radio0'\n  option ssid 'HomeNet_5G'\n  option key 'DECOY_WIFI_PASS_2026'\n",
        },
    },
    "mqtt_gateway": {
        "hostname": "mosquitto-gw02",
        "banner": "IoT MQTT Edge Broker Appliance v2.0.18\r\nlogin: ",
        "uname": "Linux mosquitto-gw02 5.15.84-v8+ #1613 SMP aarch64 GNU/Linux",
        "ip": "10.0.50.10",
        "ports": ["1883/tcp mqtt", "8883/tcp mqtts", "22/tcp ssh"],
        "files": {
            "/etc/device_users": "root:x:0:0:root:/root:/bin/sh\nmosquitto:x:112:118::/var/lib/mosquitto:/usr/sbin/nologin\n",
            "/etc/mosquitto/mosquitto.conf": "listener 1883\nallow_anonymous false\npassword_file /etc/mosquitto/creds\n",
            "/etc/mosquitto/creds": "sensor_gw:$7$101$DECOY_MQTT_HASH_VAL==\n",
        },
    },
}


TTP_RULES: List[Tuple[re.Pattern, str, str, float]] = [
    (re.compile(r"\b(uname|whoami|id|ifconfig|ip\s+addr|netstat|ps)\b", re.I), "T0846", "Remote System Discovery", 0.25),
    (re.compile(r"(device_users|mosquitto/creds|wireless|camera\.conf|config\.json)", re.I), "T0859", "Valid Accounts / Credential Access", 0.65),
    (re.compile(r"\b(fetch|tftp|ftpget|scp|download)\b", re.I), "T1105", "Ingress Tool Transfer", 0.85),
    (re.compile(r"\b(sh\s+|bash\s+|python|perl|run-script)\b", re.I), "T1059", "Command and Scripting Interpreter", 0.80),
    (re.compile(r"\b(mosquitto_sub|mosquitto_pub|mqtt)\b", re.I), "T0869.002", "Publish/Subscribe Protocol C2", 0.75),
    (re.compile(r"\b(modbus|mbpoll|opcua|plc|interlock)\b", re.I), "T0855", "Unauthorized Command Message (ICS)", 0.95),
    (re.compile(r"\b(reboot|halt|shutdown|poweroff)\b", re.I), "T0816", "Device Restart / Shutdown", 0.90),
]

URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class TelemetryEvent:
    timestamp: str
    session_id: str
    source_ip: str
    profile: str
    command: str
    response: str
    techniques: List[Dict[str, str]] = field(default_factory=list)
    iocs: Dict[str, List[str]] = field(default_factory=dict)
    risk_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "source_ip": self.source_ip,
            "profile": self.profile,
            "command": self.command,
            "response": self.response,
            "techniques": self.techniques,
            "iocs": self.iocs,
            "risk_score": round(self.risk_score, 3),
        }


def classify_command(command: str) -> Tuple[List[Dict[str, str]], Dict[str, List[str]], float]:
    techniques: List[Dict[str, str]] = []
    max_risk = 0.05
    for pattern, tech_id, name, weight in TTP_RULES:
        if pattern.search(command):
            techniques.append({"id": tech_id, "name": name})
            max_risk = max(max_risk, weight)

    urls = sorted(set(URL_RE.findall(command)))
    ips = sorted(set(IPV4_RE.findall(command)))
    iocs: Dict[str, List[str]] = {}
    if urls:
        iocs["urls"] = urls
    if ips:
        iocs["ips"] = ips
    return techniques, iocs, max_risk


class StatefulDeviceEmulator:
    """Stateful BusyBox-like shell and virtual filesystem emulator with optional LLM fallback."""

    def __init__(self, profile: str = "smart_camera", llm_endpoint: Optional[str] = None, llm_model: str = "llama3"):
        if profile not in DEVICE_PROFILES:
            raise ValueError(f"Unknown profile '{profile}'. Choose from: {list(DEVICE_PROFILES)}")
        self.profile = profile
        self.spec = DEVICE_PROFILES[profile]
        self.cwd = "/root"
        self.files: Dict[str, str] = dict(self.spec["files"])
        self.captured_downloads: List[str] = []
        self.llm_endpoint = llm_endpoint or os.getenv("HONEYPOT_LLM_ENDPOINT")
        self.llm_model = llm_model

    def _resolve_path(self, path: str) -> str:
        if not path.startswith("/"):
            path = posixpath.join(self.cwd, path)
        return posixpath.normpath(path)

    def _list_dir(self, target: str) -> str:
        norm = self._resolve_path(target)
        prefix = norm.rstrip("/") + "/"
        entries = set()
        for fpath in self.files:
            if fpath.startswith(prefix):
                rest = fpath[len(prefix):]
                entries.add(rest.split("/", 1)[0])
        if not entries and norm in self.files:
            return posixpath.basename(norm)
        return "  ".join(sorted(entries))

    def _query_llm_fallback(self, command: str) -> Optional[str]:
        if not self.llm_endpoint:
            return None
        payload = {
            "model": self.llm_model,
            "prompt": f"Emulate a concise BusyBox output for {self.profile} running command: {command}",
            "stream": False,
        }
        try:
            req = urllib.request.Request(
                self.llm_endpoint,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data.get("response") or data.get("choices", [{}])[0].get("text")
        except Exception as exc:
            logger.debug(f"LLM fallback unavailable: {exc}")
            return None

    def execute(self, raw_command: str) -> str:
        cmd = raw_command.strip()
        if not cmd:
            return ""
        parts = cmd.split()
        verb = parts[0]
        args = parts[1:]

        if verb == "pwd":
            return self.cwd
        if verb == "whoami":
            return "root"
        if verb == "id":
            return "uid=0(root) gid=0(root) groups=0(root)"
        if verb == "uname":
            return self.spec["uname"]
        if verb == "hostname":
            return self.spec["hostname"]
        if verb == "cd":
            target = self._resolve_path(args[0]) if args else "/root"
            self.cwd = target
            return ""
        if verb == "ls":
            target = args[-1] if args and not args[-1].startswith("-") else self.cwd
            return self._list_dir(target)
        if verb == "cat" and args:
            target = self._resolve_path(args[0])
            if target in self.files:
                return self.files[target].rstrip("\n")
            return f"cat: can't open '{args[0]}': No such file or directory"
        if verb == "ifconfig":
            return f"eth0      Link encap:Ethernet  HWaddr 00:1A:2B:3C:4D:5E\n          inet addr:{self.spec['ip']}  Mask:255.255.255.0"
        if verb == "netstat":
            return "Active Internet connections (only servers)\n" + "\n".join(
                f"LISTEN  0.0.0.0:{p}" for p in self.spec["ports"]
            )
        if verb == "ps":
            return "  PID USER       VSZ STAT COMMAND\n    1 root      1420 S    /sbin/init\n  142 root      2180 S    /usr/sbin/busybox"
        if verb in ("fetch", "download", "tftp"):
            urls = URL_RE.findall(cmd)
            self.captured_downloads.extend(urls)
            fname = posixpath.basename(urls[0]) if urls else "artifact.bin"
            self.files[self._resolve_path(fname or "artifact.bin")] = "# captured decoy download\n"
            return f"Connecting to remote host...\n100% |********************************|  4096  0:00:00 ETA\nSaved '{fname}'"
        if verb == "echo":
            return " ".join(args)

        llm_out = self._query_llm_fallback(cmd)
        if llm_out:
            return llm_out.strip()
        return f"sh: {verb}: not found"


class HoneypotSession:
    """Manages an interactive or simulated session, logging telemetry and IOCs."""

    def __init__(self, profile: str = "smart_camera", source_ip: str = "192.168.1.105", log_file: str = "telemetry_log.jsonl"):
        self.session_id = f"sess-{int(datetime.now(timezone.utc).timestamp() * 1000)}"
        self.source_ip = source_ip
        self.log_file = log_file
        self.emulator = StatefulDeviceEmulator(profile=profile)
        self.events: List[TelemetryEvent] = []

    def handle_command(self, command: str) -> TelemetryEvent:
        response = self.emulator.execute(command)
        techniques, iocs, risk = classify_command(command)
        event = TelemetryEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            session_id=self.session_id,
            source_ip=self.source_ip,
            profile=self.emulator.profile,
            command=command,
            response=response,
            techniques=techniques,
            iocs=iocs,
            risk_score=risk,
        )
        self.events.append(event)
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(event.to_dict()) + "\n")
        return event

    def summary(self) -> Dict[str, Any]:
        all_techs = {t["id"]: t["name"] for e in self.events for t in e.techniques}
        all_urls = sorted({u for e in self.events for u in e.iocs.get("urls", [])})
        all_ips = sorted({ip for e in self.events for ip in e.iocs.get("ips", [])})
        peak_risk = max((e.risk_score for e in self.events), default=0.0)
        return {
            "session_id": self.session_id,
            "profile": self.emulator.profile,
            "source_ip": self.source_ip,
            "commands_count": len(self.events),
            "peak_risk_score": round(peak_risk, 3),
            "mitre_techniques": all_techs,
            "captured_urls": all_urls,
            "observed_ips": all_ips,
        }


async def _handle_tcp_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, profile: str, log_file: str):
    peer = writer.get_extra_info("peername")
    src_ip = peer[0] if peer else "unknown"
    session = HoneypotSession(profile=profile, source_ip=src_ip, log_file=log_file)
    spec = DEVICE_PROFILES[profile]
    writer.write(spec["banner"].encode("utf-8"))
    await writer.drain()
    try:
        while True:
            raw = await asyncio.wait_for(reader.readline(), timeout=30.0)
            if not raw:
                break
            cmd = raw.decode("utf-8", errors="replace").strip()
            if cmd in ("exit", "quit"):
                break
            ev = session.handle_command(cmd)
            out = (ev.response + "\r\n# ").encode("utf-8")
            writer.write(out)
            await writer.drain()
    except asyncio.TimeoutError:
        pass
    finally:
        writer.close()
        await writer.wait_closed()


async def run_live_server(host: str, port: int, profile: str, log_file: str):
    server = await asyncio.start_server(
        lambda r, w: _handle_tcp_client(r, w, profile, log_file), host, port
    )
    logger.info(f"Listening on {host}:{port} emulating '{profile}'")
    async with server:
        await server.serve_forever()


def run_simulation(profile: str, log_file: str = "telemetry_log.jsonl") -> Dict[str, Any]:
    session = HoneypotSession(profile=profile, log_file=log_file)
    simulated_commands = [
        "uname -a",
        "whoami",
        "ls /etc",
        "cat /etc/device_users",
        "netstat",
        "fetch https://updates.example.invalid/telemetry-agent.bin",
        "run-script telemetry-agent.bin",
    ]
    for cmd in simulated_commands:
        ev = session.handle_command(cmd)
        logger.info(f"[CMD] {cmd} -> risk={ev.risk_score} techs={[t['id'] for t in ev.techniques]}")
    return session.summary()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LLM IoT Honeypot")
    parser.add_argument("--port", type=int, default=2222, help="Port to listen on in live mode")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Bind address")
    parser.add_argument(
        "--device-profile",
        type=str,
        default="smart_camera",
        choices=list(DEVICE_PROFILES.keys()),
        help="Device profile to emulate",
    )
    parser.add_argument("--log-file", type=str, default="telemetry_log.jsonl", help="JSONL telemetry output path")
    parser.add_argument("--live", action="store_true", help="Start live async TCP listener instead of simulation")
    args = parser.parse_args()

    if args.live:
        asyncio.run(run_live_server(args.host, args.port, args.device_profile, args.log_file))
    else:
        summary = run_simulation(args.device_profile, args.log_file)
        print(json.dumps(summary, indent=2))
