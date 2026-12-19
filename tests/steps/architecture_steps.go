package steps

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
	"unsafe"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

type architectureContext struct {
	halName     string
	reducedDone bool
	koPath      string
	addedNodes  []uint32
	capturedIP  uint64
}

func initArchitectureSteps(ctx *godog.ScenarioContext) {
	sc := &architectureContext{}

	ctx.After(func(c context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		if len(sc.addedNodes) > 0 {
			if dev, oerr := helpers.OpenUCK(); oerr == nil {
				for i := len(sc.addedNodes) - 1; i >= 0; i-- {
					_ = dev.ForceNodeState(sc.addedNodes[i], "", 0, helpers.UCK_NODE_FLAG_REMOVE)
				}
				dev.Close()
			}
			sc.addedNodes = nil
		}
		if sc.reducedDone && sc.koPath != "" {
			_, _ = helpers.RunCommand("rmmod", "uck")
			_, _ = helpers.RunCommand("insmod", sc.koPath)
			_ = helpers.EnsureClusterInitialized()
			_ = helpers.EnsureExecdRunning()
			sc.reducedDone = false
		}
		return c, nil
	})

	ctx.Step(`^the split architecture is deployed$`, sc.splitArchDeployed)
	ctx.Step(`^all existing functionality should work through the split$`, sc.allFuncWorksThroughSplit)
	ctx.Step(`^the x86_64 HAL build is used$`, sc.x86HALBuild)
	ctx.Step(`^register capture and restore should work$`, sc.regCaptureRestoreWorks)
	ctx.Step(`^only core and heartbeat modules are loaded$`, sc.onlyCoreAndHeartbeat)
	ctx.Step(`^reduced functionality should work correctly$`, sc.reducedFuncWorks)
}

func findKernelModule() string {
	if p := os.Getenv("UCK_KO_PATH"); p != "" && helpers.FileExists(p) {
		return p
	}
	unameOut, _ := helpers.RunCommand("uname", "-r")
	kver := strings.TrimSpace(unameOut)
	candidates := []string{
		"../../uck.ko",
		"../uck.ko",
		"uck.ko",
		fmt.Sprintf("/lib/modules/%s/extra/uck.ko", kver),
	}
	for _, c := range candidates {
		if helpers.FileExists(c) {
			return c
		}
	}
	return ""
}

func (sc *architectureContext) splitArchDeployed() error {
	if !helpers.NetdAvailable() {
		// In-kernel crypto provider architectures do not ship uck_netd;
		// the userspace-proxy split scenario does not apply.
		return godog.ErrSkip
	}
	if err := helpers.EnsureNetdRunning(); err != nil {
		return err
	}
	if err := helpers.EnsureExecdRunning(); err != nil {
		return err
	}
	return nil
}

func (sc *architectureContext) allFuncWorksThroughSplit() error {
	if !helpers.NetdAvailable() {
		// In-kernel crypto provider architectures do not ship uck_netd;
		// the userspace-proxy split scenario does not apply.
		return godog.ErrSkip
	}
	// 1. Remote exec via uck_execd
	marker := "/tmp/uck_split_exec_ok"
	os.Remove(marker)
	defer os.Remove(marker)
	uckRun := helpers.FindTool("uck_run")
	if uckRun == "" {
		return fmt.Errorf("uck_run binary not found")
	}
	if out, err := helpers.RunCommand(uckRun, "-n", "1", fmt.Sprintf("echo OK > %s", marker)); err != nil {
		return fmt.Errorf("uck_run failed: %w (%s)", err, out)
	}
	deadline := time.Now().Add(3 * time.Second)
	execOK := false
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(b)) == "OK" {
			execOK = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !execOK {
		return fmt.Errorf("uck_execd split execution did not produce output")
	}

	// 2. Page fetch via uck_netd
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(601, 4096*2, 1)
	mem, err := dev.MmapRegion(601, 4096*2)
	if err != nil {
		return err
	}
	copy(mem[:10], []byte("SPLIT_NETD"))
	helpers.MunmapRegion(mem)

	ec, err := helpers.DialNetdEncrypted("127.0.0.1", helpers.UCK_NETD_PORT, helpers.UCK_DEFAULT_PSK)
	if err != nil {
		return err
	}
	defer ec.Close()
	if _, err := ec.WriteEncrypted(helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_REQ, 1, 601, 0, 0, 0, 0)); err != nil {
		return err
	}
	if _, _, err := ec.ReadDecrypted(40); err != nil {
		return err
	}
	page, _, err := ec.ReadDecrypted(4096)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(page, []byte("SPLIT_NETD")) {
		return fmt.Errorf("split network proxy returned corrupted page")
	}
	return nil
}

func (sc *architectureContext) x86HALBuild() error {
	cfg, err := helpers.ReadProcFile("config")
	if err != nil {
		return err
	}
	archVal, ok := helpers.ParseProcString(cfg, "arch")
	if !ok || archVal != "x86_64" {
		return fmt.Errorf("expected HAL arch=x86_64 in /proc/uck/config, got %q", archVal)
	}
	sc.halName = archVal
	featVal, ok := helpers.ParseProcString(cfg, "cpu_features")
	if !ok || featVal == "0x0" {
		return fmt.Errorf("expected non-zero HAL cpu_features, got %q", featVal)
	}
	found, err := helpers.CheckDmesg("HAL arch=x86_64")
	if err != nil || !found {
		return fmt.Errorf("dmesg missing 'HAL arch=x86_64'")
	}
	return nil
}

func (sc *architectureContext) regCaptureRestoreWorks() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	ipCh := make(chan uint64, 1)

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
						io.ReadFull(conn, payload)
					}
					switch mtype {
					case helpers.UCK_MSG_MIGRATE_REQ:
						conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_ACCEPT, 2, 0, 0, 0, 0, epoch))
					case helpers.UCK_MSG_PROC_STATE:
						if len(payload) >= 32 {
							ipCh <- helpers.GetU64(payload[24:32])
						}
					case helpers.UCK_MSG_MIGRATE_DONE:
						conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_DONE, 2, 0, 0, 0, 0, epoch))
						return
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

	cmd := exec.Command("sleep", "10")
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	time.Sleep(50 * time.Millisecond)

	req := helpers.MigrateReq{PID: uint32(cmd.Process.Pid), DestNode: 2}
	if err := dev.Ioctl(helpers.UCK_IOC_MIGRATE_PROC, unsafe.Pointer(&req)); err != nil {
		return err
	}
	select {
	case sc.capturedIP = <-ipCh:
	case <-time.After(3 * time.Second):
		return fmt.Errorf("timed out waiting for captured IP register")
	}
	if sc.capturedIP == 0 {
		return fmt.Errorf("captured instruction pointer RIP was 0")
	}
	return nil
}

func (sc *architectureContext) onlyCoreAndHeartbeat() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root required to reload kernel module with modular subsystems")
	}
	sc.koPath = findKernelModule()
	if sc.koPath == "" {
		return fmt.Errorf("uck.ko not found for modular subsystem test")
	}

	// Stop uck_execd so /dev/uck is closed before rmmod
	_, _ = helpers.RunCommand("pkill", "-x", "uck_execd")
	time.Sleep(150 * time.Millisecond)

	if out, err := helpers.RunCommand("rmmod", "uck"); err != nil {
		return fmt.Errorf("rmmod uck failed: %w (%s)", err, out)
	}
	if out, err := helpers.RunCommand("insmod", sc.koPath, "enabled_subsys=core,heartbeat"); err != nil {
		return fmt.Errorf("insmod enabled_subsys=core,heartbeat failed: %w (%s)", err, out)
	}
	sc.reducedDone = true
	return helpers.EnsureClusterInitialized()
}

func (sc *architectureContext) reducedFuncWorks() error {
	cfg, err := helpers.ReadProcFile("config")
	if err != nil {
		return err
	}
	if !strings.Contains(cfg, "subsystems:            core heartbeat") &&
		!strings.Contains(cfg, "core heartbeat") {
		return fmt.Errorf("expected subsystems='core heartbeat', got:\n%s", cfg)
	}
	if _, err := helpers.ReadProcFile("status"); err != nil {
		return fmt.Errorf("/proc/uck/status failed in core+heartbeat mode: %w", err)
	}
	if _, err := helpers.ReadProcFile("nodes"); err != nil {
		return fmt.Errorf("/proc/uck/nodes failed in core+heartbeat mode: %w", err)
	}
	if helpers.FileExists("/proc/uck/cgroup") || helpers.FileExists("/proc/uck/futex") {
		return fmt.Errorf("optional subsystems cgroup/futex should not exist in core+heartbeat mode")
	}
	return nil
}
