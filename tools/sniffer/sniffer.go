package sniffer

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// StartPacketSniffer runs the packet sniffer on the specified network device.
// It blocks until interrupted (Ctrl+C).

type PacketInfo struct {
	Timestamp time.Time
	SrcIP     string
	DstIP     string
	Protocol  string
	SrcPort   int
	DstPort   int
	Length    int // Add this field
}

var FilterHostIP = true

func StartPacketSniffer(device string) error {
	if device == "" {
		device = "en0" // default, change as needed
	}

	snapshotLen := int32(1024)
	promiscuous := true
	timeout := pcap.BlockForever

	handle, err := pcap.OpenLive(device, snapshotLen, promiscuous, timeout)
	if err != nil {
		return fmt.Errorf("error opening device %s: %w", device, err)
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	fmt.Println("Listening for packets... Press Ctrl+C to stop.")
	for packet := range packetSource.Packets() {
		processPacket(packet)
	}

	return nil
}

func processPacket(packet gopacket.Packet) {
	fmt.Println("\n--- Packet captured at", time.Now().Format(time.RFC1123))

	// Ethernet
	if ethLayer := packet.Layer(layers.LayerTypeEthernet); ethLayer != nil {
		eth := ethLayer.(*layers.Ethernet)
		fmt.Printf("Ethernet: %s -> %s, Type: %s\n", eth.SrcMAC, eth.DstMAC, eth.EthernetType)
	}

	// IPv4
	if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
		ip := ipLayer.(*layers.IPv4)
		fmt.Printf("IPv4: %s -> %s, Protocol: %s\n", ip.SrcIP, ip.DstIP, ip.Protocol)
	}

	// IPv6
	if ip6Layer := packet.Layer(layers.LayerTypeIPv6); ip6Layer != nil {
		ip6 := ip6Layer.(*layers.IPv6)
		fmt.Printf("IPv6: %s -> %s, NextHeader: %s\n", ip6.SrcIP, ip6.DstIP, ip6.NextHeader)
	}

	// TCP
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)
		fmt.Printf("TCP: %d -> %d, Flags:", tcp.SrcPort, tcp.DstPort)
		if tcp.SYN {
			fmt.Print(" SYN")
		}
		if tcp.ACK {
			fmt.Print(" ACK")
		}
		if tcp.FIN {
			fmt.Print(" FIN")
		}
		if tcp.RST {
			fmt.Print(" RST")
		}
		fmt.Println()
	}

	// UDP
	if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp := udpLayer.(*layers.UDP)
		fmt.Printf("UDP: %d -> %d\n", udp.SrcPort, udp.DstPort)
	}

	// Optional payload dump
	const printPayload = true
	if printPayload {
		if appLayer := packet.ApplicationLayer(); appLayer != nil {
			fmt.Println("Payload:")
			fmt.Println(hex.Dump(packet.Data()))
		}
	}

	// Errors
	if err := packet.ErrorLayer(); err != nil {
		fmt.Fprintf(os.Stderr, "Error decoding packet: %v\n", err)
	}
}

func StreamPackets(device string, out chan<- PacketInfo, hostIP string) error {
	if device == "" {
		device = "en0"
	}
	snapshotLen := int32(1024)
	promiscuous := true
	timeout := pcap.BlockForever

	handle, err := pcap.OpenLive(device, snapshotLen, promiscuous, timeout)
	if err != nil {
		return fmt.Errorf("error opening device %s: %w", device, err)
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	for packet := range packetSource.Packets() {
		info := PacketInfo{Timestamp: time.Now()}
		if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
			ip := ipLayer.(*layers.IPv4)
			info.SrcIP = ip.SrcIP.String()
			info.DstIP = ip.DstIP.String()
			info.Protocol = ip.Protocol.String()
		}
		if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcp := tcpLayer.(*layers.TCP)
			info.SrcPort = int(tcp.SrcPort)
			info.DstPort = int(tcp.DstPort)
			info.Protocol = "TCP"
		}
		if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
			udp := udpLayer.(*layers.UDP)
			info.SrcPort = int(udp.SrcPort)
			info.DstPort = int(udp.DstPort)
			info.Protocol = "UDP"
		}
		info.Length = len(packet.Data()) // Add this line
		if FilterHostIP && (info.SrcIP == hostIP || info.DstIP == hostIP) {
			continue
		}
		out <- info
	}
	return nil
}

func AskFilterHostIP(hostIP string) {
	fmt.Printf("Would you like to filter out packets from your host IP (%s)? [Y/n]: ", hostIP)
	var resp string
	fmt.Scanln(&resp)
	resp = strings.TrimSpace(strings.ToLower(resp))
	if resp == "n" {
		FilterHostIP = false
	} else {
		FilterHostIP = true
	}
}
