package steps

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

type operationalContext struct {
	lastOutput   string
	lastExitCode int
	savedHB      string
	sawMigrate   atomic.Bool
	sawLeave     atomic.Bool
	addedNodes   []uint32
	childCmd     *exec.Cmd
}

func initOperationalSteps(ctx *godog.ScenarioContext) {
	sc := &operationalContext{}

	ctx.After(func(c context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		if sc.savedHB != "" {
			_ = os.WriteFile("/sys/module/uck/parameters/heartbeat_interval_ms", []byte(sc.savedHB), 0644)
			sc.savedHB = ""
		}
		if sc.childCmd != nil && sc.childCmd.Process != nil {
			_ = sc.childCmd.Process.Kill()
			_ = sc.childCmd.Wait()
			sc.childCmd = nil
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

	ctx.Step(`^invalid configuration is provided$`, sc.invalidConfig)
	ctx.Step(`^a clear error message should be displayed$`, sc.clearErrorMessage)
	ctx.Step(`^the exit code should be non-zero$`, sc.nonZeroExitCode)
	ctx.Step(`^the heartbeat interval is changed at runtime$`, sc.heartbeatIntervalChanged)
	ctx.Step(`^the new interval should take effect without module reload$`, sc.newIntervalTakesEffect)
	ctx.Step(`^cluster operations have been performed$`, sc.clusterOpsPerformed)
	ctx.Step(`^all procfs files should be readable$`, sc.procfsReadable)
	ctx.Step(`^all procfs files should contain expected data$`, sc.procfsContainExpected)
	ctx.Step(`^the module is unloaded with active processes$`, sc.moduleUnloadedWithProcs)
	ctx.Step(`^processes should be migrated to other nodes$`, sc.procsMigrated)
	ctx.Step(`^peers should be notified$`, sc.peersNotified)
}

func (sc *operationalContext) invalidConfig() error {
	uckdPath := helpers.FindTool("uckd")
	if uckdPath == "" {
		return fmt.Errorf("uckd binary not found")
	}
	sc.lastExitCode = 0
	out, err := helpers.RunCommand(uckdPath, "--node-id", "1", "--ip", "127.0.0.1", "--port", "99999")
	sc.lastOutput = out
	if ee, ok := err.(*exec.ExitError); ok {
		sc.lastExitCode = ee.ExitCode()
	} else if err != nil {
		sc.lastExitCode = 1
	}
	return nil
}

func (sc *operationalContext) clearErrorMessage() error {
	low := strings.ToLower(sc.lastOutput)
	if !strings.Contains(low, "invalid") &&
		!strings.Contains(low, "required") &&
		!strings.Contains(low, "error") {
		return fmt.Errorf("no clear error message in output: %q", sc.lastOutput)
	}
	return nil
}

func (sc *operationalContext) nonZeroExitCode() error {
	if sc.lastExitCode == 0 {
		return fmt.Errorf("expected non-zero exit code, got 0")
	}
	return nil
}

func (sc *operationalContext) heartbeatIntervalChanged() error {
	oldBytes, err := os.ReadFile("/sys/module/uck/parameters/heartbeat_interval_ms")
	if err != nil {
		return fmt.Errorf("cannot read heartbeat_interval_ms parameter: %w", err)
	}
	sc.savedHB = strings.TrimSpace(string(oldBytes))
	if err := os.WriteFile("/sys/module/uck/parameters/heartbeat_interval_ms", []byte("500"), 0644); err != nil {
		return fmt.Errorf("cannot update heartbeat_interval_ms: %w", err)
	}
	return nil
}

func (sc *operationalContext) newIntervalTakesEffect() error {
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		cfg, err := helpers.ReadProcFile("config")
		if err == nil {
			if val, ok := helpers.ParseProcString(cfg, "heartbeat_interval_ms"); ok && val == "500" {
				return nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	cfg, _ := helpers.ReadProcFile("config")
	return fmt.Errorf("heartbeat_interval_ms did not update to 500 in /proc/uck/config:\n%s", cfg)
}

func (sc *operationalContext) clusterOpsPerformed() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_, err = dev.GetCluster()
	return err
}

func (sc *operationalContext) procfsReadable() error {
	for _, name := range []string{"nodes", "cpuinfo", "meminfo", "status",
		"jobs", "latency", "pages", "errors", "migrations", "config",
		"audit", "cgroup", "futex"} {
		if _, err := helpers.ReadProcFile(name); err != nil {
			return fmt.Errorf("/proc/uck/%s unreadable: %w", name, err)
		}
	}
	return nil
}

func (sc *operationalContext) procfsContainExpected() error {
	checks := map[string]string{
		"nodes":      "NODE",
		"cpuinfo":    "Cluster CPUs:",
		"meminfo":    "ClusterTotal:",
		"status":     "UCK Cluster:",
		"jobs":       "JOB",
		"latency":    "Bucket",
		"pages":      "Total allocated:",
		"errors":     "auth:",
		"migrations": "Migrations:",
		"config":     "protocol_version:",
		"audit":      "[",
		"cgroup":     "TOTAL",
		"futex":      "active_waiters:",
	}
	for name, substr := range checks {
		out, err := helpers.ReadProcFile(name)
		if err != nil {
			return fmt.Errorf("read /proc/uck/%s: %w", name, err)
		}
		if !strings.Contains(out, substr) {
			return fmt.Errorf("/proc/uck/%s missing %q:\n%s", name, substr, out)
		}
	}
	return nil
}

func (sc *operationalContext) moduleUnloadedWithProcs() error {
	sc.sawMigrate.Store(false)
	sc.sawLeave.Store(false)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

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
					if plen > 0 && plen < 16*1024*1024 {
						io.ReadFull(conn, make([]byte, plen))
					}
					switch mtype {
					case helpers.UCK_MSG_MIGRATE_REQ:
						conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_ACCEPT, 2, 0, 0, 0, 0, epoch))
					case helpers.UCK_MSG_PROC_STATE:
						sc.sawMigrate.Store(true)
					case helpers.UCK_MSG_MIGRATE_DONE:
						conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_DONE, 2, 0, 0, 0, 0, epoch))
					case helpers.UCK_MSG_NODE_LEAVE:
						sc.sawLeave.Store(true)
					}
				}
			}(c)
		}
	}()

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()

	if err := dev.ForceNodeState(2, "127.0.0.1", port, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 2)

	cmd := exec.Command("sleep", "20")
	if err := cmd.Start(); err != nil {
		return err
	}
	sc.childCmd = cmd
	time.Sleep(50 * time.Millisecond)

	sreq := helpers.SMPReq{PID: uint32(cmd.Process.Pid)}
	if err := dev.Ioctl(helpers.UCK_IOC_ENABLE_SMP, unsafe.Pointer(&sreq)); err != nil {
		return fmt.Errorf("enable smp failed: %w", err)
	}

	return dev.Ioctl(helpers.UCK_IOC_NODE_LEAVE, nil)
}

func (sc *operationalContext) procsMigrated() error {
	if !sc.sawMigrate.Load() {
		return fmt.Errorf("active tracked process was not migrated during graceful leave")
	}
	return nil
}

func (sc *operationalContext) peersNotified() error {
	if !sc.sawLeave.Load() {
		return fmt.Errorf("peer node did not receive UCK_MSG_NODE_LEAVE notification")
	}
	return nil
}
