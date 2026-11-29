//go:build !linux

package helpers

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"time"
	"unsafe"
)

// UCKDevice wraps the /dev/uck file descriptor
type UCKDevice struct {
	fd int
}

// OpenUCK opens /dev/uck (Linux only, stub on other platforms)
func OpenUCK() (*UCKDevice, error) {
	return nil, fmt.Errorf("uck device is only available on Linux")
}

// Close closes the device
func (d *UCKDevice) Close() error {
	return fmt.Errorf("uck device is only available on Linux")
}

// FD returns the underlying file descriptor
func (d *UCKDevice) FD() int {
	return -1
}

// Ioctl performs an ioctl on the device
func (d *UCKDevice) Ioctl(cmd uintptr, arg unsafe.Pointer) error {
	return fmt.Errorf("uck ioctl is only available on Linux")
}

// IoctlRet performs an ioctl and returns integer value
func (d *UCKDevice) IoctlRet(cmd uintptr, arg unsafe.Pointer) (int, error) {
	return -1, fmt.Errorf("uck ioctl is only available on Linux")
}

// SetNode sets the local node identity
func (d *UCKDevice) SetNode(info *NodeInfo) error {
	return fmt.Errorf("uck device is only available on Linux")
}

// AddNode registers a remote node
func (d *UCKDevice) AddNode(nodeID uint32, ip string, port uint16) error {
	return fmt.Errorf("uck device is only available on Linux")
}

// ForceNodeState forces node state
func (d *UCKDevice) ForceNodeState(nodeID uint32, ip string, port uint16, flags uint16) error {
	return fmt.Errorf("uck device is only available on Linux")
}

// CreateRegion creates a shared memory region
func (d *UCKDevice) CreateRegion(regionID, size uint64, ownerNode uint32) error {
	return fmt.Errorf("uck device is only available on Linux")
}

// JoinRegion joins a shared memory region
func (d *UCKDevice) JoinRegion(regionID, size uint64, ownerNode uint32) error {
	return fmt.Errorf("uck device is only available on Linux")
}

// SetRegionACL sets per-region Unix ACLs
func (d *UCKDevice) SetRegionACL(regionID uint64, uid, gid, mode uint32) error {
	return fmt.Errorf("uck device is only available on Linux")
}

// FutexOp invokes UCK_IOC_FUTEX
func (d *UCKDevice) FutexOp(regionID, offset uint64, op, val uint32) (int, error) {
	return -1, fmt.Errorf("uck device is only available on Linux")
}

// MmapRegion maps a shared memory region
func (d *UCKDevice) MmapRegion(regionID, size uint64) ([]byte, error) {
	return nil, fmt.Errorf("uck mmap is only available on Linux")
}

// MunmapRegion unmaps a shared memory region
func MunmapRegion(data []byte) error {
	return fmt.Errorf("uck mmap is only available on Linux")
}

// GetCluster returns cluster info
func (d *UCKDevice) GetCluster() (*ClusterInfo, error) {
	return nil, fmt.Errorf("uck device is only available on Linux")
}

// IsModuleLoaded checks if uck.ko is loaded (always false on non-Linux)
func IsModuleLoaded() bool {
	return false
}

// ReadProcFile reads a /proc/uck/ file (not available on non-Linux)
func ReadProcFile(name string) (string, error) {
	return "", fmt.Errorf("/proc/uck is only available on Linux")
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

// RunCommand runs a command and returns stdout
func RunCommand(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// RunCommandAsUID runs a command with the specified UID/GID credentials.
func RunCommandAsUID(uid, gid uint32, name string, args ...string) (string, error) {
	return "", fmt.Errorf("credential switching is only available on Linux")
}

// RunCommandAsUIDEnv runs a command with UID/GID credentials and extra env vars.
func RunCommandAsUIDEnv(uid, gid uint32, env []string, name string, args ...string) (string, error) {
	return "", fmt.Errorf("credential switching is only available on Linux")
}

func IsEOPNOTSUPP(err error) bool {
	return false
}

func IsETIMEDOUT(err error) bool {
	return false
}

func IsEACCES(err error) bool {
	return false
}

// CheckDmesg searches kernel log for a pattern (not available on non-Linux)
func CheckDmesg(pattern string) (bool, error) {
	return false, fmt.Errorf("dmesg is only available on Linux")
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
	resp := make([]byte, respLen)
	_, err = io.ReadFull(conn, resp)
	if err != nil {
		return nil, err
	}
	return resp, nil
}
