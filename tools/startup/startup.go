package startup

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"runtime"
)

// SystemInfo holds info we detect at startup
type SystemInfo struct {
	OS        string
	Interface string
	Terminal  string
	HostIP    string
}

// DetectSystem gathers OS, default interface, and sets terminal type
func DetectSystem() (*SystemInfo, error) {
	sys := &SystemInfo{OS: runtime.GOOS}

	// Detect network interface
	iface, err := getDefaultInterface()
	if err != nil {
		return nil, fmt.Errorf("could not detect interface: %v", err)
	}
	sys.Interface = iface

	// Pick a terminal preference based on OS
	switch sys.OS {
	case "darwin":
		sys.Terminal = "Terminal" // could later detect iTerm2
	case "linux":
		sys.Terminal = "gnome-terminal" // fallback handled later
	case "windows":
		sys.Terminal = "cmd"
	default:
		sys.Terminal = "unknown"
	}

	hostIP, err := GetHostIP()
	if err != nil {
		sys.HostIP = ""
	} else {
		sys.HostIP = hostIP
	}

	return sys, nil
}

// getDefaultInterface tries to find an active, non-loopback interface
func getDefaultInterface() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			addrs, _ := iface.Addrs()
			for _, addr := range addrs {
				ipnet, ok := addr.(*net.IPNet)
				if ok && ipnet.IP.To4() != nil {
					return iface.Name, nil
				}
			}
		}
	}
	return "", fmt.Errorf("no active network interface found")
}

// getHostIP returns the first non-loopback IPv4 address of the host
func GetHostIP() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() {
				continue
			}
			ip = ip.To4()
			if ip == nil {
				continue // not an ipv4 address
			}
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("no non-loopback IPv4 address found")
}

// RequiresRoot maps tool names → needs elevated privileges
func RequiresRoot(tool string) bool {
	switch tool {
	case "sniffer", "watchdog", "dashboard":
		return true
	default:
		return false
	}
}

// EnsurePrivileges checks and elevates if needed
func EnsurePrivileges(tool string) {
	if !RequiresRoot(tool) {
		return
	}

	// Already privileged? continue
	if isPrivileged() {
		return
	}

	fmt.Printf("⚠️  %s requires administrator/root privileges.\n", tool)
	fmt.Print("Grant access? (y/n): ")
	var resp string
	fmt.Scanln(&resp)
	if resp != "y" {
		fmt.Println("❌ Permission denied. Returning to menu...")
		os.Exit(0)
	}

	// Relaunch with elevated privileges
	err := relaunchWithPrivileges()
	if err != nil {
		fmt.Println("❌ Failed to gain elevated privileges:", err)
		os.Exit(1)
	}

	os.Exit(0) // Parent exits after spawning elevated child
}

// check if the current user has elevated privileges
func isPrivileged() bool {
	switch runtime.GOOS {
	case "windows":
		// crude check: if username is Administrator
		// (better: call Windows API via syscall, can refine later)
		u, err := user.Current()
		if err != nil {
			return false
		}
		return u.Username == "Administrator"
	default:
		// Unix-like
		u, err := user.Current()
		if err != nil {
			return false
		}
		return u.Uid == "0"
	}
}

// Attempts to restart the program with elevated privileges
func relaunchWithPrivileges() error {
	switch runtime.GOOS {
	case "windows":
		// `runas` requires cmd wrapper
		cmd := exec.Command("runas", "/user:Administrator", os.Args[0])
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	default: // linux, darwin, bsd
		args := append([]string{os.Args[0]}, os.Args[1:]...)
		cmd := exec.Command("sudo", args...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
}
