package dashboard

import (
	"BEAGLE/tools/commands"
	"BEAGLE/tools/config"
	"BEAGLE/tools/mapper"
	"BEAGLE/tools/sniffer"
	"BEAGLE/tools/startup"
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jroimartin/gocui"
)

var lastScanResults []mapper.ScanResult
var lastScanTarget string

// var state = NewState()

type TrafficStat struct {
	Timestamp time.Time
	Bytes     int
	Packets   int
}

var trafficHistory []TrafficStat
var intervalBytes, intervalPackets int

const maxTrafficRows = 20
const trafficChartWidth = 25 // Increase from 20 to 25

func RunDashboard(device string) {
	cfg, err := config.LoadConfig("dashboard.yaml")
	if err != nil {
		fmt.Println("Could not load config:", err)
		return
	}

	go StartNetworkSummary(device) // Run summary in background

	reader := bufio.NewScanner(os.Stdin)
	fmt.Println("Dashboard command mode. Try: ignore, detail, expand, quit")
	for {
		fmt.Print("> ")
		if !reader.Scan() {
			break
		}
		input := reader.Text()
		output := commands.HandleCommand(input, cfg)
		if output != "" {
			fmt.Println(output)
			config.SaveConfig(cfg) // Save config after changes
			if output == "Exiting dashboard..." {
				break
			}
		}
	}
}

func StartNetworkSummary(device string) error {
	logFile := fmt.Sprintf("Sniff_%d.log", time.Now().Unix())
	f, err := os.Create(logFile)
	if err != nil {
		return err
	}
	defer f.Close()

	hostIP, err := startup.GetHostIP()
	if err != nil {
		fmt.Println("Error getting host IP:", err)
	} else {
		fmt.Println("Host IP:", hostIP)
	}

	packetChan := make(chan sniffer.PacketInfo)
	sniffer.AskFilterHostIP(hostIP)
	go sniffer.StreamPackets(device, packetChan, hostIP)

	var totalPackets int
	protocolBuckets := []string{"TCP", "UDP", "DNS", "ICMP", "Other"}
	protocolCount := make(map[string]int)
	portAlerts := make(map[int]int)
	senderCount := make(map[string]int)         // Track sender IPs
	senderPorts := make(map[string]map[int]int) // sender IP -> port -> count
	senderBytes := make(map[string]int)         // Track sender bytes

	var lastThreat *sniffer.PacketInfo

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case pkt := <-packetChan:
			totalPackets++
			p := strings.ToUpper(pkt.Protocol)
			found := false
			for _, bucket := range protocolBuckets {
				if p == bucket {
					protocolCount[bucket]++
					found = true
					break
				}
			}
			if !found {
				protocolCount["Other"]++
			}
			fmt.Fprintf(f, "%+v\n", pkt)
			senderCount[pkt.SrcIP]++ // Count sender IPs
			if senderPorts[pkt.SrcIP] == nil {
				senderPorts[pkt.SrcIP] = make(map[int]int)
			}
			senderPorts[pkt.SrcIP][pkt.SrcPort]++
			senderBytes[pkt.SrcIP] += pkt.Length // Track sender bytes
			if config.ThreatPorts[pkt.DstPort] {
				portAlerts[pkt.DstPort]++
				lastThreat = &pkt
			}
			intervalBytes += pkt.Length
			intervalPackets++
		case <-ticker.C:
			fmt.Print("\033[H\033[2J") // Clear screen
			// Banner
			if lastThreat != nil {
				fmt.Println("Grrrrr... new threat detected!")
				fmt.Printf("Time: %s | Src: %s | Dst: %s | Proto: %s | DstPort: %d\n",
					lastThreat.Timestamp.Format(time.RFC1123),
					lastThreat.SrcIP, lastThreat.DstIP, lastThreat.Protocol, lastThreat.DstPort)
			} else {
				fmt.Println("All good, I'll take a nap     Zzzz...")
			}
			// Vertical summary
			fmt.Println("\n--- Network Summary ---")
			fmt.Printf("Total Packets: %d\n", totalPackets)
			fmt.Println("Protocols:")
			for _, bucket := range protocolBuckets {
				fmt.Printf("  %s: %d\n", bucket, protocolCount[bucket])
			}
			fmt.Println("Threat Alerts:")
			if len(portAlerts) == 0 {
				fmt.Println("  None")
			} else {
				for port, count := range portAlerts {
					fmt.Printf("  Port %d: %d\n", port, count)
				}
			}
			// Top 5 sender IPs
			fmt.Println("\nTop 5 Sender IPs:")
			type ipCount struct {
				IP    string
				Count int
			}
			var ipCounts []ipCount
			for ip, count := range senderCount {
				ipCounts = append(ipCounts, ipCount{ip, count})
			}
			sort.Slice(ipCounts, func(i, j int) bool {
				return ipCounts[i].Count > ipCounts[j].Count
			})
			for i := 0; i < 10 && i < len(ipCounts); i++ {
				fmt.Printf("  %s: %d\n", ipCounts[i].IP, ipCounts[i].Count)
			}
			trafficHistory = append(trafficHistory, TrafficStat{
				Timestamp: time.Now(),
				Bytes:     intervalBytes,
				Packets:   intervalPackets,
			})
			if len(trafficHistory) > maxTrafficRows {
				trafficHistory = trafficHistory[len(trafficHistory)-maxTrafficRows:]
			}
			intervalBytes = 0
			intervalPackets = 0
			lastThreat = nil // Reset for next interval

			// Ping both hosts and record the faster one
			lat1, err1 := pingHost("1.1.1.1")
			lat2, err2 := pingHost("8.8.8.8")
			var latency time.Duration
			if err1 == nil && err2 == nil {
				latency = lat1
				if lat2 < lat1 {
					latency = lat2
				}
			} else if err1 == nil {
				latency = lat1
			} else if err2 == nil {
				latency = lat2
			} else {
				latency = 0
			}

			if latency > 0 {
				appendLatency(latency)
			}
		}
	}
}

func DashboardInteractive(device string) error {
	// Load config
	cfg, err := config.LoadConfig("dashboard.yaml")
	if err != nil {
		fmt.Println("Could not load config:", err)
		return err
	}

	// Initialize CUI
	g := InitCUI()
	defer g.Close()

	packetChan := make(chan sniffer.PacketInfo)
	hostIP, _ := startup.GetHostIP()
	sniffer.AskFilterHostIP(hostIP)
	go sniffer.StreamPackets(device, packetChan, hostIP)

	// Data buckets
	var totalPackets int
	protocolBuckets := []string{"TCP", "UDP", "DNS", "ICMP", "Other"}
	protocolCount := make(map[string]int)
	portAlerts := make(map[int]int)
	senderCount := make(map[string]int)
	senderPorts := make(map[string]map[int]int) // sender IP -> port -> count
	senderBytes := make(map[string]int)         // Track sender bytes
	var lastThreat *sniffer.PacketInfo

	g.SetKeybinding("input", gocui.KeyEnter, gocui.ModNone, func(g *gocui.Gui, v *gocui.View) error {
		cmd := strings.TrimSpace(v.Buffer())
		v.Clear()
		v.SetCursor(0, 0)
		output := commands.HandleCommand(cmd, cfg)
		if strings.HasPrefix(cmd, "scan ") {
			parts := strings.Fields(cmd)
			if len(parts) == 2 {
				lastScanTarget = parts[1]
				lastScanResults = mapper.ScanPorts(lastScanTarget, 1*time.Second)
			}
		}
		if output != "" {
			UpdateView(g, "summary", []string{output})
			config.SaveConfig(cfg)
			if output == "Exiting dashboard..." {
				g.Close()
				os.Exit(0)
			}
		}
		return nil
	})

	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case pkt := <-packetChan:
				if cfg.Ignored[pkt.SrcIP] || cfg.Ignored[strings.ToUpper(pkt.Protocol)] {
					continue
				}
				if cfg.Focused != "" && pkt.SrcIP != cfg.Focused && strings.ToUpper(pkt.Protocol) != cfg.Focused {
					continue
				}
				totalPackets++
				p := strings.ToUpper(pkt.Protocol)
				found := false
				for _, bucket := range protocolBuckets {
					if p == bucket {
						protocolCount[bucket]++
						found = true
						break
					}
				}
				if !found {
					protocolCount["Other"]++
				}
				senderCount[pkt.SrcIP]++
				if senderPorts[pkt.SrcIP] == nil {
					senderPorts[pkt.SrcIP] = make(map[int]int)
				}
				senderPorts[pkt.SrcIP][pkt.SrcPort]++
				senderBytes[pkt.SrcIP] += pkt.Length // Track sender bytes
				if cfg.Expanded && config.ThreatPorts[pkt.DstPort] {
					portAlerts[pkt.DstPort]++
					lastThreat = &pkt
				}
				intervalBytes += pkt.Length
				intervalPackets++
			case <-ticker.C:
				avg, min, max := pingStats(pingHistory)
				UpdateView(g, "summary", []string{
					fmt.Sprintf("Total packets: %d", totalPackets),
					fmt.Sprintf("   TCP:   %d", protocolCount["TCP"]),
					fmt.Sprintf("   UDP:   %d", protocolCount["UDP"]),
					fmt.Sprintf("   DNS:   %d", protocolCount["DNS"]),
					fmt.Sprintf("   ICMP:  %d", protocolCount["ICMP"]),
					fmt.Sprintf("   Other: %d", protocolCount["Other"]),
					"-----------------------------------",
					"   Latency Stats:",
					fmt.Sprintf("average - %v", avg),
					fmt.Sprintf("minimum - %v", min),
					fmt.Sprintf("maximum - %v", max),
					"-----------------------------------",
				})
				UpdateView(g, "alerts", func() []string {
					if len(portAlerts) == 0 && lastThreat == nil {
						return []string{"All good, I'll take a nap     Zzzz..."}
					}
					var alertLines []string
					for port, count := range portAlerts {
						alertLines = append(alertLines, fmt.Sprintf("Port %d: %d", port, count))
					}
					if lastThreat != nil {
						alertLines = append(alertLines,
							"Grrrrr... new threat detected!",
							fmt.Sprintf("Time: %s", lastThreat.Timestamp.Format(time.RFC1123)),
							fmt.Sprintf("Src: %s | Dst: %s | Proto: %s | DstPort: %d",
								lastThreat.SrcIP, lastThreat.DstIP, lastThreat.Protocol, lastThreat.DstPort),
						)
						lastThreat = nil // Reset after displaying
					}
					return alertLines
				}())
				type ipCount struct {
					IP    string
					Count int
				}
				var ipCounts []ipCount
				for ip, count := range senderCount {
					ipCounts = append(ipCounts, ipCount{ip, count})
				}
				sort.Slice(ipCounts, func(i, j int) bool { return ipCounts[i].Count > ipCounts[j].Count })
				var senderLines []string
				for i := 0; i < 5 && i < len(ipCounts); i++ {
					senderLines = append(senderLines, fmt.Sprintf("%s: %d", ipCounts[i].IP, ipCounts[i].Count))
				}
				UpdateView(g, "senders", senderLines)
				// Update traffic history
				trafficHistory = append(trafficHistory, TrafficStat{
					Timestamp: time.Now(),
					Bytes:     intervalBytes,
					Packets:   intervalPackets,
				})
				if len(trafficHistory) > maxTrafficRows {
					trafficHistory = trafficHistory[len(trafficHistory)-maxTrafficRows:]
				}
				intervalBytes = 0
				intervalPackets = 0
				avgBytes, avgPackets := rollingAvgTraffic(trafficHistory, 10)
				UpdateView(g, "traffic", []string{
					fmt.Sprintf("Rolling Avg (10): %d bytes / %d packets", avgBytes, avgPackets),
				})
				// Optionally, also show the chart below
				rollingSeries := rollingAvgSeries(trafficHistory, 10)
				var avgChartLines []string
				for _, avg := range rollingSeries {
					// Format each rolling average as a chart line
					barLen := 0
					if len(rollingSeries) > 0 {
						maxAvg := 1
						for _, v := range rollingSeries {
							if v > maxAvg {
								maxAvg = v
							}
						}
						barLen = avg * trafficChartWidth / maxAvg
					}
					bar := strings.Repeat("=", barLen)
					space := strings.Repeat(" ", trafficChartWidth-barLen)
					avgChartLines = append(avgChartLines, fmt.Sprintf("%7d |%s%s|", avg, bar, space))
				}
				UpdateView(g, "traffic", avgChartLines)

				// Ping both hosts and record the faster one
				lat1, err1 := pingHost("1.1.1.1")
				lat2, err2 := pingHost("8.8.8.8")
				var latency time.Duration
				if err1 == nil && err2 == nil {
					latency = lat1
					if lat2 < lat1 {
						latency = lat2
					}
				} else if err1 == nil {
					latency = lat1
				} else if err2 == nil {
					latency = lat2
				} else {
					latency = 0
				}

				if latency > 0 {
					appendLatency(latency)
				}
				UpdatePortsLatencyView(g, pingHistory)
			}
		}
	}()

	return g.MainLoop()
}
