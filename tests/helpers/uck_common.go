package helpers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	UCK_DEVICE       = "/dev/uck"
	UCK_IOC_MAGIC    = 'U'
	UCK_MAX_NODES    = 16
	UCK_MAX_REGIONS  = 64
	UCK_PORT_DEFAULT = 9999
	UCK_NETD_PORT    = 9998
	UCK_DEFAULT_PSK  = "uck-default-secret-change-me"
)

// Ioctl command numbers matching uck.h (magic 'U' = 0x55)
const (
	UCK_IOC_SET_NODE         = 0x400C5501
	UCK_IOC_ADD_NODE         = 0x400C5502
	UCK_IOC_CREATE_REGION    = 0x40185503
	UCK_IOC_JOIN_REGION      = 0x40185504
	UCK_IOC_GET_STATUS       = 0x800C5505
	UCK_IOC_MIGRATE_PROC     = 0x40085506
	UCK_IOC_GET_CLUSTER      = 0x80205507
	UCK_IOC_REMOTE_EXEC      = 0xC3085508
	UCK_IOC_GET_JOBS         = 0xE1885509
	UCK_IOC_ENABLE_SMP       = 0x4008550A
	UCK_IOC_FUTEX            = 0xC018550B
	UCK_IOC_NODE_LEAVE       = 0x0000550C
	UCK_IOC_GET_CGROUP       = 0x8020550D
	UCK_IOC_SET_REGION_ACL   = 0x4018550E
	UCK_IOC_FORCE_NODE_STATE = 0x400C550F
	UCK_IOC_EXECD_POLL       = 0xC3145510
)

// Node flags matching uck.h
const (
	UCK_NODE_FLAG_ALIVE     = 0x0001
	UCK_NODE_FLAG_SUSPECT   = 0x0002
	UCK_NODE_FLAG_DEAD      = 0x0004
	UCK_NODE_FLAG_NO_AVX    = 0x0008
	UCK_NODE_FLAG_MAX_TASKS = 0x0010
	UCK_NODE_FLAG_HIGH_MEM  = 0x0020
	UCK_NODE_FLAG_REMOVE    = 0x0040
)

// Wire message types matching uck.h
const (
	UCK_MSG_PAGE_REQ          = 1
	UCK_MSG_PAGE_RESP         = 2
	UCK_MSG_INVALIDATE        = 3
	UCK_MSG_INVALIDATE_ACK    = 4
	UCK_MSG_BATCH_PAGE_REQ    = 10
	UCK_MSG_BATCH_PAGE_RESP   = 11
	UCK_MSG_HEARTBEAT         = 20
	UCK_MSG_MIGRATE_REQ       = 30
	UCK_MSG_MIGRATE_ACCEPT    = 31
	UCK_MSG_MIGRATE_REJECT    = 32
	UCK_MSG_PROC_STATE        = 33
	UCK_MSG_PROC_PAGES        = 34
	UCK_MSG_MIGRATE_DONE      = 35
	UCK_MSG_MIGRATE_FAIL      = 36
	UCK_MSG_NODE_ANNOUNCE     = 50
	UCK_MSG_NODE_ANNOUNCE_ACK = 51
	UCK_MSG_NODE_LEAVE        = 52
	UCK_MSG_MIGRATE_ABORT     = 81
)

const (
	UCK_FUTEX_WAIT = 0
	UCK_FUTEX_WAKE = 1
)

// NodeInfo mirrors struct uck_node_info
type NodeInfo struct {
	NodeID uint32
	IPAddr uint32
	Port   uint16
	Flags  uint16
}

// ClusterInfo mirrors struct uck_cluster_info
type ClusterInfo struct {
	NumNodes     uint32
	TotalCPUs    uint32
	TotalMem     uint64
	TotalFree    uint64
	TotalRunning uint32
}

// MigrateReq mirrors struct uck_migrate_req
type MigrateReq struct {
	PID      uint32
	DestNode uint32
}

// RegionInfo mirrors struct uck_region_info
type RegionInfo struct {
	RegionID  uint64
	Size      uint64
	OwnerNode uint32
}

// RegionACL mirrors struct uck_region_acl
type RegionACL struct {
	RegionID uint64
	OwnerUID uint32
	OwnerGID uint32
	Mode     uint32
}

// FutexReq mirrors struct uck_futex_req
type FutexReq struct {
	RegionID uint64
	Offset   uint64
	Op       uint32
	Val      uint32
}

// RemoteExecReq mirrors struct uck_remote_exec_req
type RemoteExecReq struct {
	DestNode uint32
	Flags    uint32
	Command  [512]byte
	Workdir  [256]byte
}

// SMPReq mirrors struct uck_smp_req
type SMPReq struct {
	PID   uint32
	Flags uint32
}

// IPToUint32 converts an IPv4 string to network-byte-order uint32 (big-endian in memory -> host uint32 on LE).
func IPToUint32(ip string) uint32 {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(parsed)
}

func PutU32(buf []byte, v uint32) {
	binary.LittleEndian.PutUint32(buf, v)
}

func PutU64(buf []byte, v uint64) {
	binary.LittleEndian.PutUint64(buf, v)
}

func GetU32(buf []byte) uint32 {
	return binary.LittleEndian.Uint32(buf)
}

func GetU64(buf []byte) uint64 {
	return binary.LittleEndian.Uint64(buf)
}

func MakeMsgHeader(msgType, srcNode uint32, regionID, pageOffset uint64, payloadLen, flags, epoch uint32) []byte {
	hdr := make([]byte, 40)
	PutU32(hdr[0:4], msgType)
	PutU32(hdr[4:8], srcNode)
	PutU64(hdr[8:16], regionID)
	PutU64(hdr[16:24], pageOffset)
	PutU32(hdr[24:28], payloadLen)
	PutU32(hdr[28:32], flags)
	PutU32(hdr[32:36], epoch)
	return hdr
}

func ComputeHMACSHA256(secret string, data []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	return mac.Sum(nil)
}

// CRC32IEEE computes the un-inverted IEEE CRC-32 matching Linux kernel crc32(0, data, len).
func CRC32IEEE(data []byte) uint32 {
	var crc uint32
	for _, b := range data {
		crc = crc32.IEEETable[byte(crc)^b] ^ (crc >> 8)
	}
	return crc
}

func BuildSignedHeartbeat(srcNode, nrCPUs uint32, totalMem, freeMem uint64, loadAvg, nrRunning, cpuFeatures, epoch uint32) []byte {
	msg := make([]byte, 40+72)
	copy(msg[0:40], MakeMsgHeader(UCK_MSG_HEARTBEAT, srcNode, 0, 0, 72, cpuFeatures, epoch))
	stats := msg[40:]
	PutU32(stats[0:4], srcNode)
	PutU32(stats[4:8], nrCPUs)
	PutU64(stats[8:16], totalMem)
	PutU64(stats[16:24], freeMem)
	PutU32(stats[24:28], loadAvg)
	PutU32(stats[28:32], nrRunning)
	PutU64(stats[32:40], 1)
	sum := ComputeHMACSHA256(UCK_DEFAULT_PSK, stats[:40])
	copy(stats[40:72], sum)
	return msg
}

// NetdStream implements the HMAC-SHA256 CTR stream cipher matching uck_netd.c.
type NetdStream struct {
	key       []byte
	nonce     [8]byte
	dir       string
	offset    uint64
	cachedBlk uint64
	hasCache  bool
	block     [32]byte
}

func NewNetdStream(psk string, nonce [8]byte, dir string) *NetdStream {
	return &NetdStream{
		key:   []byte(psk),
		nonce: nonce,
		dir:   dir,
	}
}

func (s *NetdStream) XOR(buf []byte) {
	for i := range buf {
		blk := s.offset >> 5
		boff := int(s.offset & 31)
		if !s.hasCache || s.cachedBlk != blk {
			var in [19]byte
			copy(in[0:8], s.nonce[:])
			copy(in[8:11], s.dir[:3])
			binary.LittleEndian.PutUint64(in[11:19], blk)
			mac := hmac.New(sha256.New, s.key)
			mac.Write(in[:])
			copy(s.block[:], mac.Sum(nil))
			s.cachedBlk = blk
			s.hasCache = true
		}
		buf[i] ^= s.block[boff]
		s.offset++
	}
}

// NetdEncryptedConn wraps an authenticated encrypted tunnel to uck_netd.
type NetdEncryptedConn struct {
	Conn net.Conn
	C2S  *NetdStream
	S2C  *NetdStream
}

func DialNetdEncrypted(host string, port int, psk string) (*NetdEncryptedConn, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 5*time.Second)
	if err != nil {
		return nil, err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		conn.Close()
		return nil, err
	}
	hs := make([]byte, 44)
	copy(hs[0:4], "UCKT")
	copy(hs[4:12], nonce[:])
	copy(hs[12:44], ComputeHMACSHA256(psk, hs[0:12]))

	if _, err := conn.Write(hs); err != nil {
		conn.Close()
		return nil, err
	}
	ack := make([]byte, 36)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, ack); err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetReadDeadline(time.Time{})

	if string(ack[0:4]) != "UCKA" {
		conn.Close()
		return nil, fmt.Errorf("unexpected uck_netd ack magic %q", ack[0:4])
	}
	ackIn := make([]byte, 12)
	copy(ackIn[0:4], "UCKA")
	copy(ackIn[4:12], nonce[:])
	want := ComputeHMACSHA256(psk, ackIn)
	if !hmac.Equal(ack[4:36], want) {
		conn.Close()
		return nil, fmt.Errorf("uck_netd ack HMAC mismatch")
	}

	return &NetdEncryptedConn{
		Conn: conn,
		C2S:  NewNetdStream(psk, nonce, "C2S"),
		S2C:  NewNetdStream(psk, nonce, "S2C"),
	}, nil
}

func (c *NetdEncryptedConn) WriteEncrypted(plain []byte) ([]byte, error) {
	wire := make([]byte, len(plain))
	copy(wire, plain)
	c.C2S.XOR(wire)
	_, err := c.Conn.Write(wire)
	return wire, err
}

func (c *NetdEncryptedConn) ReadDecrypted(n int) (plain []byte, raw []byte, err error) {
	raw = make([]byte, n)
	c.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadFull(c.Conn, raw)
	c.Conn.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, nil, err
	}
	plain = make([]byte, n)
	copy(plain, raw)
	c.S2C.XOR(plain)
	return plain, raw, nil
}

func (c *NetdEncryptedConn) Close() error {
	return c.Conn.Close()
}

func FindTool(name string) string {
	candidates := []string{
		name,
		"/usr/sbin/" + name,
		"../../" + name,
		"../" + name,
	}
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
		if FileExists(c) {
			return c
		}
	}
	return ""
}

func ParseProcCounter(content, key string) (uint64, bool) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimSuffix(fields[0], ":") == strings.TrimSuffix(key, ":") {
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

func ParseProcString(content, key string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimSuffix(fields[0], ":") == strings.TrimSuffix(key, ":") {
			return fields[1], true
		}
	}
	return "", false
}

func EnsureClusterInitialized() error {
	if !IsModuleLoaded() {
		return fmt.Errorf("uck module is not loaded")
	}
	// Ensure node_id 1 is initialized and listener port 9999 is active.
	if err := WaitForPort("127.0.0.1", UCK_PORT_DEFAULT, 200*time.Millisecond); err == nil {
		return nil
	}
	dev, err := OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	info := NodeInfo{
		NodeID: 1,
		IPAddr: IPToUint32("127.0.0.1"),
		Port:   UCK_PORT_DEFAULT,
	}
	if err := dev.SetNode(&info); err != nil {
		return err
	}
	return WaitForPort("127.0.0.1", UCK_PORT_DEFAULT, 2*time.Second)
}

// NetdAvailable reports whether the uck_netd userspace TLS proxy is present
// and reachable. Architectures that use in-kernel crypto providers (the
// encrypt_traffic/encrypt_provider module params) do not ship uck_netd, so
// BDD scenarios that exercise the userspace proxy skip when it is absent.
func NetdAvailable() bool {
	if err := WaitForPort("127.0.0.1", UCK_NETD_PORT, 200*time.Millisecond); err == nil {
		return true
	}
	return FindTool("uck_netd") != ""
}

func EnsureNetdRunning() error {
	if err := WaitForPort("127.0.0.1", UCK_NETD_PORT, 200*time.Millisecond); err == nil {
		return nil
	}
	path := FindTool("uck_netd")
	if path == "" {
		return fmt.Errorf("uck_netd binary not found")
	}
	cmd := exec.Command(path, "--listen", strconv.Itoa(UCK_NETD_PORT), "--backend", fmt.Sprintf("127.0.0.1:%d", UCK_PORT_DEFAULT), "--daemon")
	if err := cmd.Run(); err != nil {
		return err
	}
	return WaitForPort("127.0.0.1", UCK_NETD_PORT, 3*time.Second)
}

func EnsureExecdRunning() error {
	out, err := RunCommand("pgrep", "-x", "uck_execd")
	if err == nil && strings.TrimSpace(out) != "" {
		return nil
	}
	path := FindTool("uck_execd")
	if path == "" {
		return fmt.Errorf("uck_execd binary not found")
	}
	cmd := exec.Command(path)
	if err := cmd.Start(); err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	return nil
}
