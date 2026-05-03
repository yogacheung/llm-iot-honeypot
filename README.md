# LLM IoT Honeypot 🍯🤖

LLM IoT Honeypot is a smart, adaptive honeypot designed to mimic vulnerable internet-connected devices (routers, smart cameras, industrial control systems). Instead of relying on static responses, it uses local LLMs to dynamically generate realistic device responses, fooling attackers and logging novel exploit attempts.

## How It Works
Traditional honeypots have static file systems or hardcoded responses. Advanced attackers easily identify them.
This tool bridges incoming SSH, HTTP, and Telnet connections to a lightweight LLM (like Llama 3 via Ollama or LiteLLM) prompted to behave exactly like a vulnerable IoT device running BusyBox or an exposed web admin panel.

## Features
- **Dynamic Interaction**: The LLM hallucinated realistic file systems, processes, and network configs based on the attacker's commands.
- **Protocol Support**: SSH, Telnet, HTTP.
- **Threat Logging**: Automatically parses and logs prompt injections, zero-days, and credential stuffing attempts.

## Quick Start
```bash
# Install dependencies
pip install requirements.txt

# Run the honeypot on port 2222 (SSH)
python honeypot.py --protocol ssh --port 2222 --device-profile smart_camera
```

## Security Warning
Never run this on your personal or production machine without strict Docker isolation. It is designed to be attacked!

## License
MIT
