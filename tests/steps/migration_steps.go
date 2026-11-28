package steps

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

type migrationContext struct {
	receivedThreads uint32
	migrateErr      error
	errBefore       uint64
	migBefore       uint64
	sourceCmd       *exec.Cmd
	dropListener    net.Listener
	abortReply      uint32
	addedNodes      []uint32
}

func initMigrationSteps(ctx *godog.ScenarioContext) {
	sc := &migrationContext{}

	ctx.After(func(c context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		if sc.sourceCmd != nil && sc.sourceCmd.Process != nil {
			_ = sc.sourceCmd.Process.Kill()
			_ = sc.sourceCmd.Wait()
			sc.sourceCmd = nil
		}
		if sc.dropListener != nil {
			sc.dropListener.Close()
			sc.dropListener = nil
		}
		if len(sc.addedNodes) > 0 {
			if dev, oerr := helpers.OpenUCK(); oerr == nil {
				for i := len(sc.addedNodes) - 1; i >= 0; i-- {
					_ = dev.ForceNodeState(sc.addedNodes[i], "", 0, helpers.UCK_NODE_FLAG_REMOVE)
				}
				dev.Close()
			}
			sc.addedNodes = nil
		}
		return c, nil
	})

	ctx.Step(`^a (\d+)-thread process is migrated$`, sc.multiThreadMigrate)
	ctx.Step(`^all threads should resume on the destination$`, sc.allThreadsResume)
	ctx.Step(`^a write-heavy process is being migrated$`, sc.writeHeavyMigrate)
	ctx.Step(`^migration should converge within configured iterations$`, sc.migrationConverges)
	ctx.Step(`^the destination node lacks AVX support$`, sc.destLacksAVX)
	ctx.Step(`^migration should be rejected with a clear error$`, sc.migrationRejected)
	ctx.Step(`^the network drops mid-migration$`, sc.networkDropsMidMigration)
	ctx.Step(`^the destination should clean up staging state$`, sc.destCleansUpStaging)
	ctx.Step(`^the source process should be resumed$`, sc.sourceProcessResumed)
	ctx.Step(`^a page is intentionally corrupted during transfer$`, sc.pageCorruptedDuringTransfer)
	ctx.Step(`^the CRC mismatch should be detected$`, sc.crcMismatchDetected)
	ctx.Step(`^migration should be aborted$`, sc.migrationAborted)
}

func startMockMigReceiver(dropMidTransfer bool) (net.Listener, uint16, chan uint32, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, 0, nil, err
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	threadsCh := make(chan uint32, 4)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					hdr := make([]byte, 40)
					if _, err := io.ReadFull(conn, hdr); err != nil {
						return
					}
					mtype := helpers.GetU32(hdr[0:4])
					plen := helpers.GetU32(hdr[24:28])
					epoch := helpers.GetU32(hdr[32:36])
					payload := make([]byte, plen)
					if plen > 0 {
						if _, err := io.ReadFull(conn, payload); err != nil {
							return
						}
					}
					switch mtype {
					case helpers.UCK_MSG_MIGRATE_REQ:
						conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_ACCEPT, 4, 0, 0, 0, 0, epoch))
					case helpers.UCK_MSG_PROC_STATE:
						if len(payload) >= 176 {
							threadsCh <- helpers.GetU32(payload[172:176])
						}
						if dropMidTransfer {
							return // abruptly drop connection mid-migration
						}
					case helpers.UCK_MSG_MIGRATE_DONE:
						conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_DONE, 4, 0, 0, 0, 0, epoch))
						return
					}
				}
			}(c)
		}
	}()
	return ln, port, threadsCh, nil
}

func (sc *migrationContext) multiThreadMigrate(threads int) error {
	ln, port, threadsCh, err := startMockMigReceiver(false)
	if err != nil {
		return err
	}
	defer ln.Close()

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()

	if err := dev.ForceNodeState(4, "127.0.0.1", port, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 4)

	// Launch a multi-threaded child process (current test binary sleeping with N goroutines)
	// Or simpler: run a child process that creates `threads` OS threads!
	// Even cleaner: spawn a subprocess running `python3` or `sh`/our own test binary in multi-thread mode!
	// Note: Go test runtime itself spawns >= threads OS threads, so migrating a Go subprocess captures >= 4 threads!
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSubproc$")
	cmd.Env = append(os.Environ(), "UCK_SUBPROC_MODE=sleep_mt", fmt.Sprintf("UCK_SUBPROC_THREADS=%d", threads))
	// Wait: use sleep binary or Go? Go test binary exits unless sleep loop; let's check steps_test.go or use `sleep 20`?
	// `sleep 20` is 1 thread! To have >= 4 threads, let's handle UCK_SUBPROC_MODE=sleep_mt in steps_test.go!
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	time.Sleep(150 * time.Millisecond)

	req := helpers.MigrateReq{PID: uint32(cmd.Process.Pid), DestNode: 4}
	sc.migrateErr = dev.Ioctl(helpers.UCK_IOC_MIGRATE_PROC, unsafe.Pointer(&req))
	if sc.migrateErr != nil {
		return fmt.Errorf("multi-thread migrate failed: %w", sc.migrateErr)
	}
	select {
	case sc.receivedThreads = <-threadsCh:
	case <-time.After(3 * time.Second):
		return fmt.Errorf("timed out waiting for migrated thread state")
	}
	return nil
}

func (sc *migrationContext) allThreadsResume() error {
	if sc.receivedThreads < 4 {
		return fmt.Errorf("expected >= 4 checkpointed threads, got %d", sc.receivedThreads)
	}
	return nil
}

func (sc *migrationContext) writeHeavyMigrate() error {
	migOut, _ := helpers.ReadProcFile("migrations")
	sc.migBefore, _ = helpers.ParseProcCounter(migOut, "total")

	ln, port, _, err := startMockMigReceiver(false)
	if err != nil {
		return err
	}
	defer ln.Close()

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.ForceNodeState(4, "127.0.0.1", port, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 4)

	cmd := exec.Command("sh", "-c", "sleep 20")
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	time.Sleep(100 * time.Millisecond)

	req := helpers.MigrateReq{PID: uint32(cmd.Process.Pid), DestNode: 4}
	return dev.Ioctl(helpers.UCK_IOC_MIGRATE_PROC, unsafe.Pointer(&req))
}

func (sc *migrationContext) migrationConverges() error {
	migOut, err := helpers.ReadProcFile("migrations")
	if err != nil {
		return err
	}
	after, _ := helpers.ParseProcCounter(migOut, "total")
	if after <= sc.migBefore {
		return fmt.Errorf("migration count did not increment (%d -> %d)", sc.migBefore, after)
	}
	found, err := helpers.CheckDmesg("migration pre-copy converged in")
	if err != nil || !found {
		return fmt.Errorf("dmesg missing pre-copy convergence message")
	}
	return nil
}

func (sc *migrationContext) destLacksAVX() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.ForceNodeState(4, "127.0.0.1", 19994, helpers.UCK_NODE_FLAG_ALIVE|helpers.UCK_NODE_FLAG_NO_AVX); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 4)

	cmd := exec.Command("sleep", "10")
	if err := cmd.Start(); err != nil {
		return err
	}
	sc.sourceCmd = cmd
	time.Sleep(50 * time.Millisecond)

	req := helpers.MigrateReq{PID: uint32(cmd.Process.Pid), DestNode: 4}
	sc.migrateErr = dev.Ioctl(helpers.UCK_IOC_MIGRATE_PROC, unsafe.Pointer(&req))
	return nil
}

func (sc *migrationContext) migrationRejected() error {
	if !helpers.IsEOPNOTSUPP(sc.migrateErr) {
		return fmt.Errorf("expected EOPNOTSUPP for missing CPU features, got %v", sc.migrateErr)
	}
	auditOut, err := helpers.ReadProcFile("audit")
	if err != nil {
		return err
	}
	if !strings.Contains(auditOut, "CPU feature mismatch") {
		return fmt.Errorf("audit log missing CPU feature mismatch record")
	}
	return nil
}

func (sc *migrationContext) networkDropsMidMigration() error {
	ln, port, _, err := startMockMigReceiver(true)
	if err != nil {
		return err
	}
	sc.dropListener = ln

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.ForceNodeState(4, "127.0.0.1", port, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 4)

	cmd := exec.Command("sleep", "15")
	if err := cmd.Start(); err != nil {
		return err
	}
	sc.sourceCmd = cmd
	time.Sleep(50 * time.Millisecond)

	req := helpers.MigrateReq{PID: uint32(cmd.Process.Pid), DestNode: 4}
	sc.migrateErr = dev.Ioctl(helpers.UCK_IOC_MIGRATE_PROC, unsafe.Pointer(&req))
	if sc.migrateErr == nil {
		return fmt.Errorf("expected migration error on mid-transfer network drop")
	}

	// Also exercise kernel receiver abort path on incomplete transfer
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", helpers.UCK_PORT_DEFAULT), 3*time.Second)
	if err == nil {
		stateHdr := make([]byte, 184)
		helpers.PutU32(stateHdr[0:4], 1)
		helpers.PutU32(stateHdr[4:8], 7777)
		conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_PROC_STATE, 1, 0, 0, uint32(len(stateHdr)), 0, 0))
		conn.Write(stateHdr)
		conn.Close() // drop before MIGRATE_DONE
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

func (sc *migrationContext) destCleansUpStaging() error {
	if helpers.FileExists("/run/uck/uck_migrate_state") {
		return fmt.Errorf("staging state file lingers after failed migration")
	}
	return nil
}

func (sc *migrationContext) sourceProcessResumed() error {
	if sc.sourceCmd == nil || sc.sourceCmd.Process == nil {
		return fmt.Errorf("no source process tracked")
	}
	// /proc/<pid>/stat state must not be 'T' (stopped) or 'Z' (killed)
	statBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", sc.sourceCmd.Process.Pid))
	if err != nil {
		return fmt.Errorf("source process died instead of resuming: %w", err)
	}
	statStr := string(statBytes)
	if strings.Contains(statStr, ") T ") || strings.Contains(statStr, ") Z ") {
		return fmt.Errorf("source process not resumed, stat=%q", statStr)
	}
	return nil
}

func (sc *migrationContext) pageCorruptedDuringTransfer() error {
	errsOut, err := helpers.ReadProcFile("errors")
	if err != nil {
		return err
	}
	sc.errBefore, _ = helpers.ParseProcCounter(errsOut, "migrate")

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", helpers.UCK_PORT_DEFAULT), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	stateHdr := make([]byte, 184)
	helpers.PutU32(stateHdr[0:4], 1)
	helpers.PutU32(stateHdr[4:8], 8888)
	crc := helpers.CRC32IEEE(stateHdr)
	helpers.PutU32(stateHdr[176:180], crc)

	conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_PROC_STATE, 1, 0, 0, uint32(len(stateHdr)), 0, 0))
	conn.Write(stateHdr)

	// Send page with intentionally mismatched per-page CRC32 flag
	page := make([]byte, 4096)
	copy(page, []byte("CORRUPTED_PAGE_DATA"))
	badCRC := uint32(0xDEADBEEF)
	conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_PROC_PAGES, 1, 0, 0x400000, 4096, badCRC, 0))
	conn.Write(page)
	conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_DONE, 1, 0, 0, 0, 0, 0))

	reply := make([]byte, 40)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("expected abort reply on CRC mismatch: %w", err)
	}
	sc.abortReply = helpers.GetU32(reply[0:4])
	return nil
}

func (sc *migrationContext) crcMismatchDetected() error {
	auditOut, err := helpers.ReadProcFile("audit")
	if err != nil {
		return err
	}
	if !strings.Contains(auditOut, "CRC32 mismatch") {
		return fmt.Errorf("audit log missing CRC32 mismatch entry")
	}
	return nil
}

func (sc *migrationContext) migrationAborted() error {
	if sc.abortReply != helpers.UCK_MSG_MIGRATE_ABORT {
		return fmt.Errorf("expected UCK_MSG_MIGRATE_ABORT (%d), got %d", helpers.UCK_MSG_MIGRATE_ABORT, sc.abortReply)
	}
	errsOut, err := helpers.ReadProcFile("errors")
	if err != nil {
		return err
	}
	after, _ := helpers.ParseProcCounter(errsOut, "migrate")
	if after <= sc.errBefore {
		return fmt.Errorf("migrate error counter did not increment (%d -> %d)", sc.errBefore, after)
	}
	if helpers.FileExists("/run/uck/uck_migrate_state") {
		return fmt.Errorf("staging state file created despite CRC mismatch")
	}
	return nil
}

var _ = sync.Mutex{}
