package commands

import (
	"BEAGLE/tools/config"
	"BEAGLE/tools/mapper"
	"fmt"
	"strings"
	"time"
)

func HandleCommand(cmd string, cfg *config.DashboardConfig) string {
	parts := strings.Fields(cmd)
	if len(parts) == 0 {
		return ""
	}

	switch parts[0] {
	case "ignore":
		if len(parts) < 2 {
			return "Usage: ignore <ip|protocol>"
		}
		target := parts[1]
		if cfg.Ignored == nil {
			cfg.Ignored = make(map[string]bool)
		}
		cfg.Ignored[target] = true
		return fmt.Sprintf("Ignored: %s", target)

	case "detail":
		if len(parts) < 2 {
			return "Usage: detail <ip|protocol>"
		}
		cfg.Focused = parts[1]
		return fmt.Sprintf("Focused on: %s", cfg.Focused)

	case "expand":
		cfg.Expanded = !cfg.Expanded
		return fmt.Sprintf("Expanded mode: %v", cfg.Expanded)

	case "quit", "exit":
		return "Exiting dashboard..."

	case "scan":
		if len(parts) < 2 {
			return "Usage: scan <target_ip>"
		}
		target := parts[1]
		timeout := 1 * time.Second
		results := mapper.ScanPorts(target, timeout)
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("Scan results for %s:\n", target))
		for _, r := range results {
			status := "closed"
			if r.Open {
				status = "open"
			}
			sb.WriteString(fmt.Sprintf("Port %d: %s\n", r.Port, status))
		}
		return sb.String()

	default:
		return "Unknown command: " + parts[0]
	}
}
