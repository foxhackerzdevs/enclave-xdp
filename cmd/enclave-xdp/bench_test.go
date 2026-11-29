package main

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	xdpDrop = 1
	xdpPass = 2
)

// buildEthernetIPv4Frame constructs a 64-byte Ethernet + IPv4 + L4 test packet.
func buildEthernetIPv4Frame(srcIP, dstIP net.IP, proto uint8, srcPort, dstPort uint16, payload []byte) []byte {
	const ethLen = 14
	const ipLen = 20
	const udpLen = 8

	totalLen := ethLen + ipLen + udpLen + len(payload)
	if totalLen < 64 {
		totalLen = 64
	}
	pkt := make([]byte, totalLen)

	// Ethernet header: dst MAC, src MAC, EtherType IPv4 (0x0800)
	pkt[12] = 0x08
	pkt[13] = 0x00

	// IPv4 header
	ip := pkt[ethLen:]
	ip[0] = 0x45 // Version 4, IHL 5 (20 bytes)
	binary.BigEndian.PutUint16(ip[2:4], uint16(totalLen-ethLen))
	ip[8] = 64 // TTL
	ip[9] = proto
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())

	// UDP / L4 header
	l4 := ip[ipLen:]
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	if proto == 17 { // UDP
		binary.BigEndian.PutUint16(l4[4:6], uint16(udpLen+len(payload)))
	}

	copy(l4[udpLen:], payload)
	return pkt
}

// buildRoCEv2Packet creates a valid RoCEv2 (UDP/4791) packet with a 12-byte InfiniBand BTH.
func buildRoCEv2Packet(srcIP, dstIP net.IP, opcode uint8, pkey uint16) []byte {
	bth := make([]byte, 12)
	bth[0] = opcode
	bth[1] = 0x00
	binary.BigEndian.PutUint16(bth[2:4], pkey)
	return buildEthernetIPv4Frame(srcIP, dstIP, 17, 45000, 4791, bth)
}

func loadTestXDP(tb testing.TB) *ebpf.Collection {
	tb.Helper()
	if runtime.GOOS != "linux" {
		tb.Skip("BPF_PROG_TEST_RUN requires Linux kernel; skipping on " + runtime.GOOS)
	}

	objPath := filepath.Join("..", "..", "bpf", "enclave_xdp.o")
	if _, err := os.Stat(objPath); os.IsNotExist(err) {
		tb.Skip("Compiled eBPF object bpf/enclave_xdp.o not found; run 'make bpf' first")
	}

	_ = rlimit.RemoveMemlock()

	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		tb.Skipf("Failed to load eBPF collection spec: %v", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		tb.Skipf("Failed to load eBPF program into kernel (requires CAP_BPF/root): %v", err)
	}
	tb.Cleanup(func() { coll.Close() })

	// Populate allowlist with 10.0.0.0/8
	allowMap := coll.Maps["allowed_egress_ips"]
	key, err := parseCIDRToLPM("10.0.0.0/8")
	if err != nil {
		tb.Fatalf("parseCIDRToLPM: %v", err)
	}
	val := uint8(1)
	if err := allowMap.Put(&key, &val); err != nil {
		tb.Fatalf("allowMap.Put: %v", err)
	}

	return coll
}

func TestXDPKernelVerdicts(t *testing.T) {
	coll := loadTestXDP(t)
	prog := coll.Programs["enclave_xdp_guard"]

	// 1. Allowlisted RoCEv2 RDMA Write -> XDP_PASS
	pktPass := buildRoCEv2Packet(net.ParseIP("10.1.2.3"), net.ParseIP("10.1.2.4"), 0x0A, 0x8001)
	ret, err := prog.Run(&ebpf.RunOptions{Data: pktPass, Repeat: 1})
	if err != nil {
		t.Fatalf("prog.Run failed: %v", err)
	}
	if ret != xdpPass {
		t.Errorf("allowlisted RoCEv2 got verdict %d, want XDP_PASS (%d)", ret, xdpPass)
	}

	// 2. Unauthorized RoCEv2 RDMA Write from untrusted source -> XDP_DROP
	pktDropRoCE := buildRoCEv2Packet(net.ParseIP("198.51.100.42"), net.ParseIP("10.1.2.4"), 0x0A, 0x8001)
	ret, err = prog.Run(&ebpf.RunOptions{Data: pktDropRoCE, Repeat: 1})
	if err != nil {
		t.Fatalf("prog.Run failed: %v", err)
	}
	if ret != xdpDrop {
		t.Errorf("unauthorized RoCEv2 got verdict %d, want XDP_DROP (%d)", ret, xdpDrop)
	}

	// 3. Unauthorized external TCP egress -> XDP_DROP
	pktDropEgress := buildEthernetIPv4Frame(net.ParseIP("10.1.2.3"), net.ParseIP("8.8.8.8"), 6, 51234, 443, nil)
	ret, err = prog.Run(&ebpf.RunOptions{Data: pktDropEgress, Repeat: 1})
	if err != nil {
		t.Fatalf("prog.Run failed: %v", err)
	}
	if ret != xdpDrop {
		t.Errorf("unauthorized external egress got verdict %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
}

func BenchmarkXDPAllowedRoCEv2(b *testing.B) {
	coll := loadTestXDP(b)
	prog := coll.Programs["enclave_xdp_guard"]
	pkt := buildRoCEv2Packet(net.ParseIP("10.1.2.3"), net.ParseIP("10.1.2.4"), 0x0A, 0x8001)

	b.ResetTimer()
	ret, err := prog.Run(&ebpf.RunOptions{
		Data:   pkt,
		Repeat: uint32(b.N),
		Reset:  b.ResetTimer,
	})
	b.StopTimer()
	if err != nil {
		b.Fatalf("BPF_PROG_TEST_RUN failed: %v", err)
	}
	if ret != xdpPass {
		b.Fatalf("unexpected verdict %d, want XDP_PASS (%d)", ret, xdpPass)
	}
}

func BenchmarkXDPBlockedRoCEv2Opcode(b *testing.B) {
	coll := loadTestXDP(b)
	prog := coll.Programs["enclave_xdp_guard"]
	pkt := buildRoCEv2Packet(net.ParseIP("198.51.100.42"), net.ParseIP("10.1.2.4"), 0x0A, 0x8001)

	b.ResetTimer()
	ret, err := prog.Run(&ebpf.RunOptions{
		Data:   pkt,
		Repeat: uint32(b.N),
		Reset:  b.ResetTimer,
	})
	b.StopTimer()
	if err != nil {
		b.Fatalf("BPF_PROG_TEST_RUN failed: %v", err)
	}
	if ret != xdpDrop {
		b.Fatalf("unexpected verdict %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
}

func BenchmarkXDPEgressLPMDrop(b *testing.B) {
	coll := loadTestXDP(b)
	prog := coll.Programs["enclave_xdp_guard"]
	pkt := buildEthernetIPv4Frame(net.ParseIP("10.1.2.3"), net.ParseIP("8.8.8.8"), 6, 51234, 443, nil)

	b.ResetTimer()
	ret, err := prog.Run(&ebpf.RunOptions{
		Data:   pkt,
		Repeat: uint32(b.N),
		Reset:  b.ResetTimer,
	})
	b.StopTimer()
	if err != nil {
		b.Fatalf("BPF_PROG_TEST_RUN failed: %v", err)
	}
	if ret != xdpDrop {
		b.Fatalf("unexpected verdict %d, want XDP_DROP (%d)", ret, xdpDrop)
	}
}

func BenchmarkParseCIDRToLPM(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := parseCIDRToLPM("172.16.0.0/12"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFormatRoceOpcode(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = formatRoceOpcode(0x0A)
	}
}

func BenchmarkJSONAlertSerialization(b *testing.B) {
	alert := JSONAlert{
		Timestamp:  "2026-11-24T21:00:00Z",
		Severity:   "HIGH",
		Type:       "ROCEV2_UNAUTHORIZED_RDMA_OPCODE",
		Action:     "XDP_DROP",
		SrcIP:      "10.0.1.20",
		DstIP:      "10.0.2.30",
		SrcPort:    12345,
		DstPort:    4791,
		RoceOpcode: "RC_RDMA_WRITE_ONLY (0x0a)",
		RocePkey:   "0x8001",
		Message:    "Unauthorized RDMA Write crossing tenant boundary",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := json.Marshal(alert); err != nil {
			b.Fatal(err)
		}
	}
}
