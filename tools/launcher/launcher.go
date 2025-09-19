package launcher

import (
	"BEAGLE/tools/startup"
	"fmt"
	"os/exec"
)

// LaunchInNewTerminal runs a command in a new terminal window/tab depending on OS
// This sounds super cool, but it is broken for now so will not be implemented until later :(
func LaunchInNewTerminal(sys *startup.SystemInfo, cmd string) error {
	switch sys.OS {
	case "darwin":
		// macOS with AppleScript
		return exec.Command("osascript", "-e",
			fmt.Sprintf(`tell application "Terminal" to do script "%s"`, cmd)).Start()

	case "linux":
		// Try gnome-terminal, fallback to xterm
		err := exec.Command("gnome-terminal", "--", "bash", "-c", cmd).Start()
		if err != nil {
			return exec.Command("xterm", "-e", cmd).Start()
		}
		return nil

	case "windows":
		// Launch cmd with "start"
		return exec.Command("cmd", "/C", "start", "cmd", "/K", cmd).Start()

	default:
		return fmt.Errorf("unsupported OS: %s", sys.OS)
	}
}
