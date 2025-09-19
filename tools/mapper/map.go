package mapper

import (
	"BEAGLE/tools/config"
	"fmt"
	"net"
	"time"
)

// ScanResult holds the result for a port scan
type ScanResult struct {
	Port int
	Open bool
}

// ScanPorts scans the ThreatPorts from config on the target address
func ScanPorts(address string, timeout time.Duration) []ScanResult {
	// Convert ThreatPorts map to a slice
	var ports []int
	for port := range config.ThreatPorts {
		ports = append(ports, port)
	}
	results := make([]ScanResult, len(ports))
	for i, port := range ports {
		target := fmt.Sprintf("%s:%d", address, port)
		conn, err := net.DialTimeout("tcp", target, timeout)
		if err != nil {
			results[i] = ScanResult{Port: port, Open: false}
		} else {
			results[i] = ScanResult{Port: port, Open: true}
			conn.Close()
		}
	}
	return results
}
