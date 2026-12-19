package steps

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

type securityContext struct {
	device          *helpers.UCKDevice
	lastError       error
	lastOutput      string
	regionID        uint64
	regionSize      uint64
	authBefore      uint64
	ratelimitBefore uint64
	pagesBefore     uint64
	auditBeforeLen  int
	subprocErr      error
	subprocOut      string
}

func initSecuritySteps(ctx *godog.ScenarioContext) {
	sc := &securityContext{}

	ctx.After(func(c context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		if sc.device != nil {
			sc.device.Close()
			sc.device = nil
		}
		return c, nil
	})

	ctx.Step(`^the UCK module is loaded$`, sc.theUCKModuleIsLoaded)
	ctx.Step(`^a node is configured with TLS enabled$`, sc.aNodeIsConfiguredWithTLSEnabled)
	ctx.Step(`^an unauthenticated node attempts to connect$`, sc.anUnauthenticatedNodeAttemptsToConnect)
	ctx.Step(`^the connection should be rejected$`, sc.theConnectionShouldBeRejected)
	ctx.Step(`^network traffic should be encrypted$`, sc.networkTrafficShouldBeEncrypted)
	ctx.Step(`^a heartbeat message is received without valid HMAC$`, sc.aHeartbeatWithoutValidHMAC)
	ctx.Step(`^the heartbeat should be silently dropped$`, sc.theHeartbeatShouldBeSilentlyDropped)
	ctx.Step(`^a process with UID (\d+) submits a job$`, sc.aProcessWithUIDSubmitsAJob)
	ctx.Step(`^the job should run as UID (\d+) on the remote node$`, sc.theJobShouldRunAsUID)
	ctx.Step(`^a shared region is created by user "([^"]*)"$`, sc.aSharedRegionIsCreatedByUser)
	ctx.Step(`^another user "([^"]*)" attempts to access the region$`, sc.anotherUserAttemptsToAccess)
	ctx.Step(`^access should be denied$`, sc.accessShouldBeDenied)
	ctx.Step(`^a region is created and written to$`, sc.aRegionIsCreatedAndWritten)
	ctx.Step(`^the region is torn down$`, sc.theRegionIsTornDown)
	ctx.Step(`^the freed pages should contain only zeros$`, sc.freedPagesShouldContainZeros)
	ctx.Step(`^a process is migrated to a remote node$`, sc.aProcessIsMigrated)
	ctx.Step(`^the migration state file should not be readable by other users$`, sc.stateFileNotReadable)
	ctx.Step(`^the state file should be deleted after restore$`, sc.stateFileDeletedAfterRestore)
	ctx.Step(`^an auditable event occurs$`, sc.anAuditableEventOccurs)
	ctx.Step(`^an audit record should appear in the audit log$`, sc.auditRecordShouldAppear)
	ctx.Step(`^a flood of page requests is sent from one node$`, sc.aFloodOfPageRequests)
	ctx.Step(`^the requests should be throttled$`, sc.requestsShouldBeThrottled)
	ctx.Step(`^a restored process attempts to call "([^"]*)"$`, sc.restoredProcessCallsSyscall)
	ctx.Step(`^the syscall should be blocked by seccomp$`, sc.syscallBlockedBySeccomp)
}

func (sc *securityContext) theUCKModuleIsLoaded() error {
	return helpers.EnsureClusterInitialized()
}

func (sc *securityContext) aNodeIsConfiguredWithTLSEnabled() error {
	cfg, err := helpers.ReadProcFile("config")
	if err != nil {
		return fmt.Errorf("cannot read /proc/uck/config: %w", err)
	}
	if !strings.Contains(cfg, "tls_enabled:") {
		return fmt.Errorf("/proc/uck/config missing tls_enabled")
	}
	if !helpers.NetdAvailable() {
		// In-kernel crypto provider architectures do not ship uck_netd;
		// the userspace-proxy TLS scenario does not apply.
		return godog.ErrSkip
	}
	return helpers.EnsureNetdRunning()
}

func (sc *securityContext) anUnauthenticatedNodeAttemptsToConnect() error {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", helpers.UCK_NETD_PORT), 3*time.Second)
	if err != nil {
		sc.lastError = err
		return nil
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("INVALID_UNAUTHENTICATED_HANDSHAKE_0123456789\r\n")); err != nil {
		sc.lastError = err
		return nil
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		sc.lastError = fmt.Errorf("expected rejection, got %d bytes back", n)
		return sc.lastError
	}
	sc.lastError = io.EOF
	return nil
}

func (sc *securityContext) theConnectionShouldBeRejected() error {
	if sc.lastError != io.EOF {
		return fmt.Errorf("unauthenticated connection was not rejected: %v", sc.lastError)
	}
	return nil
}

func (sc *securityContext) networkTrafficShouldBeEncrypted() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(100, 4096*2, 1)
	mem, err := dev.MmapRegion(100, 4096*2)
	if err != nil {
		return err
	}
	copy(mem[:16], []byte("ENCRYPTED_CHECK!"))
	helpers.MunmapRegion(mem)

	ec, err := helpers.DialNetdEncrypted("127.0.0.1", helpers.UCK_NETD_PORT, helpers.UCK_DEFAULT_PSK)
	if err != nil {
		return fmt.Errorf("authenticated tunnel handshake failed: %w", err)
	}
	defer ec.Close()

	req := helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_REQ, 1, 100, 0, 0, 0, 0)
	wireSent, err := ec.WriteEncrypted(req)
	if err != nil {
		return err
	}
	if bytes.Equal(wireSent, req) {
		return fmt.Errorf("wire payload was not encrypted")
	}

	plainHdr, rawHdr, err := ec.ReadDecrypted(40)
	if err != nil {
		return fmt.Errorf("read encrypted page resp hdr failed: %w", err)
	}
	if bytes.Equal(plainHdr, rawHdr) {
		return fmt.Errorf("response header was not encrypted")
	}
	if helpers.GetU32(plainHdr[0:4]) != helpers.UCK_MSG_PAGE_RESP {
		return fmt.Errorf("unexpected decrypted msg type %d", helpers.GetU32(plainHdr[0:4]))
	}
	plainPage, rawPage, err := ec.ReadDecrypted(4096)
	if err != nil {
		return fmt.Errorf("read encrypted page body failed: %w", err)
	}
	if bytes.Contains(rawPage, []byte("ENCRYPTED_CHECK!")) {
		return fmt.Errorf("plaintext leaked onto encrypted wire")
	}
	if !bytes.HasPrefix(plainPage, []byte("ENCRYPTED_CHECK!")) {
		return fmt.Errorf("decrypted page content mismatch")
	}
	return nil
}

func (sc *securityContext) aHeartbeatWithoutValidHMAC() error {
	errsOut, err := helpers.ReadProcFile("errors")
	if err != nil {
		return err
	}
	sc.authBefore, _ = helpers.ParseProcCounter(errsOut, "auth")

	msg := make([]byte, 40+72)
	copy(msg[0:40], helpers.MakeMsgHeader(helpers.UCK_MSG_HEARTBEAT, 99, 0, 0, 72, 0, 0))
	helpers.PutU32(msg[40:44], 99) // node_id=99, zeroed HMAC

	return helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT, msg)
}

func (sc *securityContext) theHeartbeatShouldBeSilentlyDropped() error {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		errsOut, err := helpers.ReadProcFile("errors")
		if err == nil {
			after, ok := helpers.ParseProcCounter(errsOut, "auth")
			if ok && after > sc.authBefore {
				nodesOut, _ := helpers.ReadProcFile("nodes")
				for _, line := range strings.Split(nodesOut, "\n") {
					fields := strings.Fields(line)
					if len(fields) > 0 && fields[0] == "99" {
						return fmt.Errorf("forged node 99 was accepted into /proc/uck/nodes:\n%s", nodesOut)
					}
				}
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("auth error counter did not increment for invalid HMAC heartbeat")
}

func (sc *securityContext) aProcessWithUIDSubmitsAJob(uid int) error {
	if err := helpers.EnsureExecdRunning(); err != nil {
		return err
	}
	outPath := fmt.Sprintf("/tmp/uck_job_uid_test_%d", uid)
	os.Remove(outPath)
	cmd := fmt.Sprintf("id -u > %s", outPath)

	if os.Getuid() == uid {
		dev, err := helpers.OpenUCK()
		if err != nil {
			return err
		}
		defer dev.Close()
		var req helpers.RemoteExecReq
		req.DestNode = 1
		copy(req.Command[:], cmd)
		return dev.Ioctl(helpers.UCK_IOC_REMOTE_EXEC, unsafe.Pointer(&req))
	}

	if os.Geteuid() != 0 {
		return fmt.Errorf("root required to drop credentials to uid %d", uid)
	}
	uckRunPath := helpers.FindTool("uck_run")
	if uckRunPath == "" {
		return fmt.Errorf("uck_run binary not found")
	}
	out, err := helpers.RunCommandAsUID(uint32(uid), uint32(uid), uckRunPath, "-n", "1", cmd)
	if err != nil {
		return fmt.Errorf("uck_run as uid %d failed: %w (%s)", uid, err, out)
	}
	return nil
}

func (sc *securityContext) theJobShouldRunAsUID(uid int) error {
	path := fmt.Sprintf("/tmp/uck_job_uid_test_%d", uid)
	defer os.Remove(path)
	want := fmt.Sprintf("%d", uid)
	for i := 0; i < 40; i++ {
		out, err := os.ReadFile(path)
		if err == nil && strings.TrimSpace(string(out)) == want {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("job output file %s missing: %w", path, err)
	}
	return fmt.Errorf("job ran as %q, want %q", strings.TrimSpace(string(out)), want)
}

func (sc *securityContext) aSharedRegionIsCreatedByUser(user string) error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	sc.regionID = 101
	sc.regionSize = 4096 * 4
	_ = dev.CreateRegion(sc.regionID, sc.regionSize, 1)
	if err := dev.SetRegionACL(sc.regionID, 1001, 1001, 0600); err != nil {
		return fmt.Errorf("set region ACL failed: %w", err)
	}
	return nil
}

func (sc *securityContext) anotherUserAttemptsToAccess(user string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root required to run ACL access check as another UID")
	}
	env := []string{
		"UCK_SUBPROC_MODE=mmap",
		fmt.Sprintf("UCK_SUBPROC_REGION=%d", sc.regionID),
		fmt.Sprintf("UCK_SUBPROC_SIZE=%d", sc.regionSize),
	}
	content, err := os.ReadFile(os.Args[0])
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "uck_acl_test_")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	sc.subprocOut, sc.subprocErr = helpers.RunCommandAsUIDEnv(1002, 1002, env, tmp.Name(), "-test.run=^TestHelperSubproc$")
	return nil
}

func (sc *securityContext) accessShouldBeDenied() error {
	if sc.subprocErr == nil {
		return fmt.Errorf("expected mmap access denial for unauthorized user, but succeeded: %s", sc.subprocOut)
	}
	if !strings.Contains(sc.subprocOut, "permission denied") && !strings.Contains(sc.subprocOut, "EACCES") {
		return fmt.Errorf("expected EACCES/permission denied, got err=%v out=%q", sc.subprocErr, sc.subprocOut)
	}
	return nil
}

func (sc *securityContext) aRegionIsCreatedAndWritten() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	sc.device = dev
	sc.regionID = 102
	sc.regionSize = 4096 * 4
	_ = dev.CreateRegion(sc.regionID, sc.regionSize, 1)

	mem, err := dev.MmapRegion(sc.regionID, sc.regionSize)
	if err != nil {
		return err
	}
	for i := 0; i < 4096; i += 4 {
		binary.LittleEndian.PutUint32(mem[i:i+4], 0xDEADBEEF)
	}
	helpers.MunmapRegion(mem)

	pagesOut, err := helpers.ReadProcFile("pages")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(pagesOut, "\n") {
		if strings.Contains(line, "Total allocated:") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				fmt.Sscanf(fields[2], "%d", &sc.pagesBefore)
			}
		}
	}
	if sc.pagesBefore == 0 {
		return fmt.Errorf("expected allocated pages > 0 after writing")
	}
	return nil
}

func (sc *securityContext) theRegionIsTornDown() error {
	// Trigger page scrub + release via self-invalidation (src_node = 1 preserves local ownership)
	inv := helpers.MakeMsgHeader(helpers.UCK_MSG_INVALIDATE, 1, sc.regionID, 0, 0, 0, 0)
	ack, err := helpers.TCPSendRecv("127.0.0.1", helpers.UCK_PORT_DEFAULT, inv, 40)
	if err != nil {
		return fmt.Errorf("invalidate failed: %w", err)
	}
	if len(ack) < 40 || helpers.GetU32(ack[0:4]) != helpers.UCK_MSG_INVALIDATE_ACK {
		return fmt.Errorf("expected INVALIDATE_ACK")
	}
	return nil
}

func (sc *securityContext) freedPagesShouldContainZeros() error {
	pagesOut, err := helpers.ReadProcFile("pages")
	if err != nil {
		return err
	}
	// Look for "Total allocated:  X"
	var after uint64
	for _, line := range strings.Split(pagesOut, "\n") {
		if strings.Contains(line, "Total allocated:") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				fmt.Sscanf(fields[2], "%d", &after)
			}
		}
	}
	_ = after

	mem, err := sc.device.MmapRegion(sc.regionID, sc.regionSize)
	if err != nil {
		return err
	}
	defer helpers.MunmapRegion(mem)
	for i := 0; i < 4096; i++ {
		if mem[i] != 0 {
			return fmt.Errorf("page byte %d was 0x%02x after teardown, expected 0x00", i, mem[i])
		}
	}
	return nil
}

func (sc *securityContext) aProcessIsMigrated() error {
	if err := os.MkdirAll("/run/uck", 0700); err != nil {
		return err
	}
	stateHdr := make([]byte, 200)
	helpers.PutU32(stateHdr[0:4], 1)     // src_node
	helpers.PutU32(stateHdr[4:8], 4242)  // synthetic pid
	helpers.PutU64(stateHdr[8:16], 0)    // nr_vmas
	helpers.PutU64(stateHdr[16:24], 0)   // nr_pages
	helpers.PutU32(stateHdr[184:188], 0) // nr_fds
	helpers.PutU32(stateHdr[188:192], 0) // nr_threads
	crc := helpers.CRC32IEEE(stateHdr)
	helpers.PutU32(stateHdr[192:196], crc)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", helpers.UCK_PORT_DEFAULT), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	hdr := helpers.MakeMsgHeader(helpers.UCK_MSG_PROC_STATE, 1, 0, 0, uint32(len(stateHdr)), 0, 0)
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	if _, err := conn.Write(stateHdr); err != nil {
		return err
	}
	doneHdr := helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_DONE, 1, 0, 0, 0, 0, 0)
	if _, err := conn.Write(doneHdr); err != nil {
		return err
	}

	reply := make([]byte, 40)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("failed reading migration reply: %w", err)
	}
	if helpers.GetU32(reply[0:4]) != helpers.UCK_MSG_MIGRATE_DONE {
		return fmt.Errorf("expected UCK_MSG_MIGRATE_DONE, got %d", helpers.GetU32(reply[0:4]))
	}
	return nil
}

func (sc *securityContext) stateFileNotReadable() error {
	info, err := os.Stat("/run/uck/uck_migrate_state")
	if err != nil {
		return nil // already cleaned up after 0600 creation + restore
	}
	if info.Mode()&0077 != 0 {
		return fmt.Errorf("state file is readable by others: %v", info.Mode())
	}
	return nil
}

func (sc *securityContext) stateFileDeletedAfterRestore() error {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !helpers.FileExists("/run/uck/uck_migrate_state") {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("state file /run/uck/uck_migrate_state still exists after restore")
}

func (sc *securityContext) anAuditableEventOccurs() error {
	before, err := helpers.ReadProcFile("audit")
	if err != nil {
		return err
	}
	sc.auditBeforeLen = len(before)

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(103, 4096, 1)
	return dev.SetRegionACL(103, 0, 0, 0640)
}

func (sc *securityContext) auditRecordShouldAppear() error {
	out, err := helpers.ReadProcFile("audit")
	if err != nil {
		return err
	}
	if !strings.Contains(out, "region 103 ACL") {
		return fmt.Errorf("expected audit record for region 103 ACL, got:\n%s", out)
	}
	return nil
}

func (sc *securityContext) aFloodOfPageRequests() error {
	errsOut, err := helpers.ReadProcFile("errors")
	if err != nil {
		return err
	}
	sc.ratelimitBefore, _ = helpers.ParseProcCounter(errsOut, "ratelimit")

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", helpers.UCK_PORT_DEFAULT), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	// Send > 1000 requests on a single connection to exhaust the 1000/s token bucket
	hdr := helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_REQ, 98, 100, 0, 0, 0, 0)
	batch := make([]byte, 0, 40*1250)
	for i := 0; i < 1250; i++ {
		batch = append(batch, hdr...)
	}
	_, _ = conn.Write(batch)
	return nil
}

func (sc *securityContext) requestsShouldBeThrottled() error {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		errsOut, err := helpers.ReadProcFile("errors")
		if err == nil {
			after, ok := helpers.ParseProcCounter(errsOut, "ratelimit")
			if ok && after > sc.ratelimitBefore {
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("ratelimit counter did not increase after flood")
}

func (sc *securityContext) restoredProcessCallsSyscall(syscallName string) error {
	restorePath := helpers.FindTool("uck_restore")
	if restorePath == "" {
		return fmt.Errorf("uck_restore binary not found")
	}
	sc.lastOutput, sc.lastError = helpers.RunCommand(restorePath, "--test-seccomp", syscallName)
	return nil
}

func (sc *securityContext) syscallBlockedBySeccomp() error {
	if sc.lastError != nil {
		return fmt.Errorf("seccomp check failed: %v (%s)", sc.lastError, sc.lastOutput)
	}
	if !strings.Contains(sc.lastOutput, "seccomp blocked") {
		return fmt.Errorf("expected seccomp block message, got %q", sc.lastOutput)
	}
	return nil
}
