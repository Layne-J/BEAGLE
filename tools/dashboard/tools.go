package dashboard

import (
	"fmt"
	"os/exec"
	"strings"
	"time"
)

var hostIP string

func pingHost(host string) (time.Duration, error) {
	start := time.Now()
	// Use system ping, 1 packet, 1 second timeout
	cmd := exec.Command("ping", "-c", "1", "-W", "1", host)
	err := cmd.Run()
	latency := time.Since(start)
	if err != nil {
		return 0, err
	}
	return latency, nil
}

func pingStats(history []time.Duration) (avg, min, max time.Duration) {
	if len(history) == 0 {
		return 0, 0, 0
	}
	min = history[0]
	max = history[0]
	var sum time.Duration
	for _, v := range history {
		sum += v
		if v < min {
			min = v
		}
		if v > max {
			max = v
		}
	}
	avg = sum / time.Duration(len(history))
	return
}

func trafficChart(history []TrafficStat) []string {
	if len(history) == 0 {
		return []string{"No traffic yet."}
	}
	maxBytes := 0
	for _, stat := range history {
		if stat.Bytes > maxBytes {
			maxBytes = stat.Bytes
		}
	}
	if maxBytes == 0 {
		maxBytes = 1
	}
	chart := make([]string, len(history))
	for i, stat := range history {
		barLen := stat.Bytes * trafficChartWidth / maxBytes // scale to max 25 chars
		bar := strings.Repeat("=", barLen)
		space := strings.Repeat(" ", trafficChartWidth-barLen)
		chart[i] = fmt.Sprintf("%7s |%s%s|", formatBytes(stat.Bytes), bar, space)
	}
	return chart
}

func rollingAvgTraffic(history []TrafficStat, window int) (avgBytes, avgPackets int) {
	n := len(history)
	if n == 0 {
		return 0, 0
	}
	start := 0
	if n > window {
		start = n - window
	}
	var sumBytes, sumPackets int
	for i := start; i < n; i++ {
		sumBytes += history[i].Bytes
		sumPackets += history[i].Packets
	}
	count := n - start
	avgBytes = sumBytes / count
	avgPackets = sumPackets / count
	return
}

func rollingAvgSeries(history []TrafficStat, window int) []int {
	n := len(history)
	if n == 0 {
		return nil
	}
	series := make([]int, n)
	for i := 0; i < n; i++ {
		start := 0
		if i+1 > window {
			start = i + 1 - window
		}
		var sum int
		count := i + 1 - start
		for j := start; j <= i; j++ {
			sum += history[j].Bytes
		}
		series[i] = sum / count
	}
	return series
}

func contains(ports []int, port int) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}
