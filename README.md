# BEAGLE

BEAGLE stands for Basic Evaluation and Analysis af Gateway and Link Events.
Mostly chosen because I love beagles, and it fits for a sniffer toolset
BEAGLE is a modular network and cloud development toolkit written in Go, designed for aspiring Network Developers and Cloud Developers. This project demonstrates proficiency in GoLang, network monitoring, cloud automation, and system tooling.

## Features
- **Modular Architecture:** Organized into tools for commands, configuration, dashboard UI, launcher, mapping, sniffing, startup routines, tracking, and watchdog monitoring.
- **Network Tools:** Includes packet sniffer, network mapper, and watchdog for monitoring network activity.
- **Cloud Automation:** Easily extendable for cloud resource management and automation tasks.
- **Dashboard UI:** Command-line user interface for managing and visualizing network/cloud operations.
- **Configuration Management:** Centralized config and global variable management for scalable deployments.

## Directory Structure
```
BEAGLE/
├── dashboard.yaml
├── go.mod
├── go.sum
├── main.go
└── tools/
  ├── commands/
  │   └── commands.go
  ├── config/
  │   ├── config.go
  │   └── globalVars.go
  ├── dashboard/
  │   ├── CUI.go
  │   ├── dashboard.go
  │   └── tools.go
  ├── launcher/
  │   └── launcher.go
  ├── mapper/
  │   └── map.go
  ├── sniffer/
  │   └── sniffer.go
  ├── startup/
  │   └── startup.go
  ├── tracker/
  └── watchdog/
    └── watchdog.go
```

## Getting Started
1. **Clone the repository:**
   ```sh
   git clone https://github.com/Layne-J/BEAGLE.git
   cd BEAGLE
   ```
2. **Install Go:**
   Ensure Go 1.18+ is installed. [Download Go](https://golang.org/dl/)
3. **Build and Run:**
   ```sh
   go build -o beagle main.go
   ./beagle
   ```

## Usage
- Configure your dashboard and tools via `dashboard.yaml`.

## Dashboard YAML Configuration
The `dashboard.yaml` file controls dashboard behavior and network monitoring settings. It uses YAML syntax, which is easy to read and modify. Here is an overview of its structure:

```yaml
ignored:
   127.0.0.1: true   # List IPs to ignore (true = ignore)
focused: ""           # IP or hostname to focus on (empty = none)
expanded: true        # Whether to expand dashboard details (true/false)
threat_ports:
   - 22              # List of ports considered threats (e.g., SSH, Telnet, SMB, RDP)
   - 23
   - 445
   - 3389
```

### YAML Syntax Tips
- Indentation matters: use spaces, not tabs.
- Key-value pairs are separated by colons (`:`).
- Lists use dashes (`-`) under a key.
- Strings can be quoted or unquoted.

### Customizing
- Add or remove IPs under `ignored` to control what is filtered out.
- Set `focused` to an IP or hostname to highlight it in the dashboard.
- Toggle `expanded` to show/hide extra dashboard details.
- Add ports to `threat_ports` to monitor additional network threats.

This structure makes it easy for users of any experience level to modify dashboard behavior. If you need more fields, simply add them following the same YAML conventions.
- Extend functionality by adding modules in the `tools/` directory.
- Use the CLI dashboard for interactive management.

## Why BEAGLE?
- **Resume Ready:** Showcases advanced GoLang skills, network automation, and CLI tooling design.
- **Extensible:** Easily add new tools for network/cloud tasks.
- **Professional Structure:** Follows best practices for Go projects.

## License
MIT

---
*Created by Layne Johnson*
