//go:build linux

package helpers

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// UCKDevice wraps the /dev/uck file descriptor
type UCKDevice struct {
	fd int
}

// OpenUCK opens /dev/uck
func OpenUCK() (*UCKDevice, error) {
	fd, err := syscall.Open(UCK_DEVICE, syscall.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w (is uck.ko loaded?)", UCK_DEVICE, err)
	}
	return &UCKDevice{fd: fd}, nil
}

// Close closes the device
func (d *UCKDevice) Close() error {
	return syscall.Close(d.fd)
}

// FD returns the underlying file descriptor
func (d *UCKDevice) FD() int {
	return d.fd
}

// Ioctl performs an ioctl on the device
func (d *UCKDevice) Ioctl(cmd uintptr, arg unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd), cmd, uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

// IoctlRet performs an ioctl and returns both the integer return value and error
func (d *UCKDevice) IoctlRet(cmd uintptr, arg unsafe.Pointer) (int, error) {
	r1, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd), cmd, uintptr(arg))
	if errno != 0 {
		return int(r1), errno
	}
	return int(r1), nil
}

// SetNode sets the local node identity
func (d *UCKDevice) SetNode(info *NodeInfo) error {
	return d.Ioctl(UCK_IOC_SET_NODE, unsafe.Pointer(info))
}

// AddNode registers a remote node
func (d *UCKDevice) AddNode(nodeID uint32, ip string, port uint16) error {
	info := NodeInfo{
		NodeID: nodeID,
		IPAddr: IPToUint32(ip),
		Port:   port,
	}
	return d.Ioctl(UCK_IOC_ADD_NODE, unsafe.Pointer(&info))
}

// ForceNodeState forces a remote node state / flags for fault-injection tests
func (d *UCKDevice) ForceNodeState(nodeID uint32, ip string, port uint16, flags uint16) error {
	info := NodeInfo{
		NodeID: nodeID,
		IPAddr: IPToUint32(ip),
		Port:   port,
		Flags:  flags,
	}
	return d.Ioctl(UCK_IOC_FORCE_NODE_STATE, unsafe.Pointer(&info))
}

// CreateRegion creates a shared memory region
func (d *UCKDevice) CreateRegion(regionID, size uint64, ownerNode uint32) error {
	info := RegionInfo{
		RegionID:  regionID,
		Size:      size,
		OwnerNode: ownerNode,
	}
	return d.Ioctl(UCK_IOC_CREATE_REGION, unsafe.Pointer(&info))
}

// JoinRegion joins an existing shared memory region
func (d *UCKDevice) JoinRegion(regionID, size uint64, ownerNode uint32) error {
	info := RegionInfo{
		RegionID:  regionID,
		Size:      size,
		OwnerNode: ownerNode,
	}
	return d.Ioctl(UCK_IOC_JOIN_REGION, unsafe.Pointer(&info))
}

// SetRegionACL sets per-region Unix ACLs
func (d *UCKDevice) SetRegionACL(regionID uint64, uid, gid, mode uint32) error {
	acl := RegionACL{
		RegionID: regionID,
		OwnerUID: uid,
		OwnerGID: gid,
		Mode:     mode,
	}
	return d.Ioctl(UCK_IOC_SET_REGION_ACL, unsafe.Pointer(&acl))
}

// FutexOp invokes UCK_IOC_FUTEX
func (d *UCKDevice) FutexOp(regionID, offset uint64, op, val uint32) (int, error) {
	req := FutexReq{
		RegionID: regionID,
		Offset:   offset,
		Op:       op,
		Val:      val,
	}
	return d.IoctlRet(UCK_IOC_FUTEX, unsafe.Pointer(&req))
}

// MmapRegion maps a shared memory region via /dev/uck
func (d *UCKDevice) MmapRegion(regionID, size uint64) ([]byte, error) {
	offset := int64(regionID) * int64(os.Getpagesize())
	return syscall.Mmap(d.fd, offset, int(size), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
}

// MunmapRegion unmaps a previously mapped shared memory region
func MunmapRegion(data []byte) error {
	return syscall.Munmap(data)
}

// GetCluster returns cluster info
func (d *UCKDevice) GetCluster() (*ClusterInfo, error) {
	var info ClusterInfo
	err := d.Ioctl(UCK_IOC_GET_CLUSTER, unsafe.Pointer(&info))
	return &info, err
}

// IsModuleLoaded checks if uck.ko is loaded
func IsModuleLoaded() bool {
	data, err := os.ReadFile("/proc/modules")
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "uck ")
}

// ReadProcFile reads a /proc/uck/ file
func ReadProcFile(name string) (string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/uck/%s", name))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// WaitForPort waits for a TCP port to be listening
func WaitForPort(host string, port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), time.Second)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s:%d", host, port)
}

// RunCommand runs a command and returns combined output
func RunCommand(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// RunCommandAsUID runs a command with the specified UID/GID credentials.
func RunCommandAsUID(uid, gid uint32, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid},
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// RunCommandAsUIDEnv runs a command with UID/GID credentials and extra environment vars.
func RunCommandAsUIDEnv(uid, gid uint32, env []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	if uid != 0 || gid != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: uid, Gid: gid},
		}
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func IsEOPNOTSUPP(err error) bool {
	return err == syscall.EOPNOTSUPP
}

func IsETIMEDOUT(err error) bool {
	return err == syscall.ETIMEDOUT
}

func IsEACCES(err error) bool {
	return err == syscall.EACCES || err == syscall.EPERM
}

// CheckDmesg searches kernel log for a pattern
func CheckDmesg(pattern string) (bool, error) {
	out, err := RunCommand("dmesg")
	if err != nil {
		return false, err
	}
	return strings.Contains(out, pattern), nil
}

// FileExists checks if a file exists
func FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// TCPSend sends raw bytes to a host:port
func TCPSend(host string, port int, data []byte) error {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(data)
	return err
}

// TCPSendRecv sends data and receives a response
func TCPSendRecv(host string, port int, data []byte, respLen int) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_, err = conn.Write(data)
	if err != nil {
		return nil, err
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp := make([]byte, respLen)
	_, err = io.ReadFull(conn, resp)
	if err != nil {
		return nil, err
	}
	return resp, nil
}
