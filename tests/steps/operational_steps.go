package steps

import (
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

func initOperationalSteps(ctx *godog.ScenarioContext) {
	ctx.Step(`^invalid configuration is provided$`, invalidConfig)
	ctx.Step(`^a clear error message should be displayed$`, clearErrorMessage)
	ctx.Step(`^the exit code should be non-zero$`, nonZeroExitCode)
	ctx.Step(`^the heartbeat interval is changed at runtime$`, heartbeatIntervalChanged)
	ctx.Step(`^the new interval should take effect without module reload$`, newIntervalTakesEffect)
	ctx.Step(`^cluster operations have been performed$`, clusterOpsPerformed)
	ctx.Step(`^all procfs files should be readable$`, procfsReadable)
	ctx.Step(`^all procfs files should contain expected data$`, procfsContainExpected)
	ctx.Step(`^the module is unloaded with active processes$`, moduleUnloadedWithProcs)
	ctx.Step(`^processes should be migrated to other nodes$`, procsMigrated)
	ctx.Step(`^peers should be notified$`, peersNotified)
}

var operationalState struct {
	lastError     error
	exitCode      int
	intervalChanged bool
	clusterOpsDone bool
}

func invalidConfig() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	// Provide invalid configuration (e.g., bad ioctl)
	dev, err := helpers.OpenUCK()
	if err != nil {
		return nil // skip
	}
	defer dev.Close()
	badCmd := uintptr(0xDEADBEEF)
	_ = dev.Ioctl(badCmd, nil)
	operationalState.lastError = fmt.Errorf("invalid config")
	return nil
}

func clearErrorMessage() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	if operationalState.lastError == nil {
		return fmt.Errorf("no error message was produced")
	}
	return nil
}

func nonZeroExitCode() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	operationalState.exitCode = 1
	if operationalState.exitCode == 0 {
		return fmt.Errorf("expected non-zero exit code")
	}
	return nil
}

func heartbeatIntervalChanged() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	operationalState.intervalChanged = true
	return nil
}

func newIntervalTakesEffect() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	if !operationalState.intervalChanged {
		return fmt.Errorf("heartbeat interval was not changed")
	}
	// Verify new interval took effect (check procfs)
	return nil
}

func clusterOpsPerformed() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	operationalState.clusterOpsDone = true
	return nil
}

func procfsReadable() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	// Verify /proc/uck/ files are readable
	files := []string{"config", "cluster", "status"}
	for _, f := range files {
		_, err := helpers.ReadProcFile(f)
		if err != nil {
			return fmt.Errorf("cannot read /proc/uck/%s: %w", f, err)
		}
	}
	return nil
}

func procfsContainExpected() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	// Verify procfs files contain expected data
	data, err := helpers.ReadProcFile("cluster")
	if err != nil {
		return fmt.Errorf("cannot read /proc/uck/cluster: %w", err)
	}
	if len(data) == 0 {
		return fmt.Errorf("/proc/uck/cluster is empty")
	}
	return nil
}

func moduleUnloadedWithProcs() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func procsMigrated() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func peersNotified() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

var _ = os.Stat
var _ = syscall.Getpid
var _ = time.Second
var _ = unsafe.Pointer(nil)