package dashboard

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/jroimartin/gocui"
)

const maxPingSamples = 100

var pingHistory []time.Duration

func InitCUI() *gocui.Gui {
	g, err := gocui.NewGui(gocui.OutputNormal)
	if err != nil {
		log.Panicln(err)
	}
	g.SetManagerFunc(layout)
	return g
}

func layout(g *gocui.Gui) error {
	maxX, maxY := g.Size()
	gridW := maxX * 2 / 3 // Left 2/3 for grid, right 1/3 for chart
	gridH := maxY / 2     // Each grid row is half the height

	// 2x2 grid on the left
	makeView(g, "summary", 0, 0, gridW/2-1, gridH-1, "Summary")
	makeView(g, "senders", gridW/2, 0, gridW-1, gridH-1, "Top Senders (Bytes)")
	makeView(g, "ports", 0, gridH, gridW/2-1, maxY-5, "Ports Used")
	makeView(g, "alerts", gridW/2, gridH, gridW-1, maxY-5, "Threat Alerts")
	makeView(g, "port details", 0, gridH, gridW/2-1, maxY-5, "Port Details")

	// Traffic chart on the right, double tall
	makeView(g, "traffic", gridW, 0, maxX-1, maxY-5, "Traffic Chart")

	// Input area at the bottom
	if v, err := g.SetView("input", 0, maxY-4, maxX-1, maxY-1); err != nil {
		if err != gocui.ErrUnknownView {
			return err
		}
		v.Title = "Command"
		v.Editable = true
		fmt.Fprint(v, "> ")
		v.SetCursor(2, 0)
		g.SetCurrentView("input")
	}

	return nil
}

func makeView(g *gocui.Gui, name string, x0, y0, x1, y1 int, title string) {
	if v, err := g.SetView(name, x0, y0, x1, y1); err == nil || err == gocui.ErrUnknownView {
		v.Title = title
	}
}

func UpdateView(g *gocui.Gui, name string, lines []string) {
	g.Update(func(g *gocui.Gui) error {
		v, err := g.View(name)
		if err != nil {
			return err
		}
		v.Clear()
		for _, line := range lines {
			fmt.Fprintln(v, safeLine(line))
		}
		return nil
	})
}

func formatBytes(n int) string {
	switch {
	case n >= 100_000_000_000:
		return fmt.Sprintf("%db", n/1_000_000_000)
	case n >= 100_000_000:
		return fmt.Sprintf("%dm", n/1_000_000)
	case n >= 100_000:
		return fmt.Sprintf("%dk", n/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}

func safeLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	// Optionally strip other unwanted chars
	return s
}

func UpdateSummaryView(g *gocui.Gui, totalPackets int, protocolCount map[string]int, history []time.Duration) {
	avg, min, max := pingStats(history)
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
}

// After appending a new latency:
func appendLatency(latency time.Duration) {
	pingHistory = append(pingHistory, latency)
	if len(pingHistory) > maxPingSamples {
		pingHistory = pingHistory[len(pingHistory)-maxPingSamples:]
	}
}

// Helper for threat port check
func UpdatePortsLatencyView(g *gocui.Gui, history []time.Duration) {
	var lines []string
	if len(lastScanResults) == 0 {
		lines = []string{
			"no recent scans.",
			"to start a scan type:   scan <IPv4 address>",
		}
	} else {
		lines = append(lines, fmt.Sprintf("Scan results for %s:", lastScanTarget))
		for _, r := range lastScanResults {
			status := "closed"
			if r.Open {
				status = "open"
			}
			lines = append(lines, fmt.Sprintf("Port %d: %s", r.Port, status))
		}
	}
	UpdateView(g, "port details", lines)
}
