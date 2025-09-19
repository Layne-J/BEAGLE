package watchdog

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

var SuspiciousPorts = map[uint16]string{
	21:   "FTP",
	22:   "SSH",
	23:   "Telnet",
	25:   "SMTP",
	137:  "NetBIOS Name Service",
	139:  "NetBIOS Session Service",
	445:  "SMB",
	1433: "MSSQL",
	3389: "RDP",
	5900: "VNC",
}

var logFile *os.File
var logger *log.Logger

// Tracks offenders
var offenderCounts = map[string]int{}

// RunWatchdog starts the watchdog in a goroutine.
// Returns a stop channel so main can stop it later.
func RunWatchdog(device string) (chan bool, error) {
	if device == "" {
		device = "en0"
	}

	// Setup logging
	var err error
	logFile, err = os.OpenFile("watchdog.log",
		os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, fmt.Errorf("could not open watchdog.log: %w", err)
	}
	logger = log.New(logFile, "", log.LstdFlags)

	snapshotLen := int32(1024)
	promiscuous := true
	timeout := pcap.BlockForever

	handle, err := pcap.OpenLive(device, snapshotLen, promiscuous, timeout)
	if err != nil {
		return nil, fmt.Errorf("error opening device %s: %w", device, err)
	}

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	fmt.Println("🐶 Watchdog is running in background… logging to watchdog.log")

	stop := make(chan bool)

	go func() {
		defer logFile.Close()
		defer handle.Close()
		for {
			select {
			case <-stop:
				fmt.Println("\n🐾 Watchdog stopped.")
				printSummary()
				return
			case packet := <-packetSource.Packets():
				if packet != nil {
					checkPacket(packet)
				}
			}
		}
	}()

	return stop, nil
}

func checkPacket(packet gopacket.Packet) {
	ts := time.Now().Format(time.RFC1123)

	var srcIP, dstIP string
	if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
		ip := ipLayer.(*layers.IPv4)
		srcIP, dstIP = ip.SrcIP.String(), ip.DstIP.String()
	}
	if ip6Layer := packet.Layer(layers.LayerTypeIPv6); ip6Layer != nil {
		ip6 := ip6Layer.(*layers.IPv6)
		srcIP, dstIP = ip6.SrcIP.String(), ip6.DstIP.String()
	}

	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)
		checkPort(ts, srcIP, dstIP, uint16(tcp.SrcPort), "TCP")
		checkPort(ts, srcIP, dstIP, uint16(tcp.DstPort), "TCP")
	}

	if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp := udpLayer.(*layers.UDP)
		checkPort(ts, srcIP, dstIP, uint16(udp.SrcPort), "UDP")
		checkPort(ts, srcIP, dstIP, uint16(udp.DstPort), "UDP")
	}
}

func checkPort(ts, srcIP, dstIP string, port uint16, proto string) {
	if desc, ok := SuspiciousPorts[port]; ok {
		alert := fmt.Sprintf(
			"🚨 Watchdog Alert [%s]\nProto: %s\nSource: %s\nDest: %s\nPort: %d (%s)\n",
			ts, proto, srcIP, dstIP, port, desc,
		)

		// Growl on the terminal
		fmt.Println("INTRUDER! Grrrrr 🐾")
		fmt.Fprintln(os.Stderr, alert)

		// Log to file
		if logger != nil {
			logger.Println(alert)
		}

		// Track offenders
		offenderCounts[srcIP]++
	}
}

func printSummary() {
	if len(offenderCounts) == 0 {
		fmt.Println("✅ No suspicious activity detected.")
		return
	}
	fmt.Println("🚨 Summary of offenders:")
	for ip, count := range offenderCounts {
		fmt.Printf("  %s → %d alerts\n", ip, count)
	}
}
