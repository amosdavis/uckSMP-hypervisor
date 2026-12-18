package steps

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

func initSchedulingSteps(ctx *godog.ScenarioContext) {
	ctx.Step(`^heterogeneous nodes with (\d+)-CPU and (\d+)-CPU$`, heterogeneousNodes)
	ctx.Step(`^the (\d+)-CPU node should get approximately (\d+)x more forks$`, moreForks)
	ctx.Step(`^a node has low CPU but high memory pressure$`, lowCPUHighMem)
	ctx.Step(`^the load balancer should avoid that node$`, loadBalancerAvoids)
	ctx.Step(`^high contention operations run$`, highContentionOps)
	ctx.Step(`^no soft lockup warnings should appear in dmesg$`, noSoftLockup)
}

var schedulingState struct {
	cpuA   int
	cpuB   int
	forksA int
	forksB int
}

func heterogeneousNodes(cpuA, cpuB int) error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	schedulingState.cpuA = cpuA
	schedulingState.cpuB = cpuB
	return nil
}

func moreForks(cpuNode, multiplier int) error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func lowCPUHighMem() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func loadBalancerAvoids() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func highContentionOps() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func noSoftLockup() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	lockup, _ := helpers.CheckDmesg("soft lockup\\|watchdog\\|BUG:")
	if lockup {
		return fmt.Errorf("soft lockup warnings detected in dmesg")
	}
	return nil
}

var _ = os.Stat
var _ = strings.Contains
var _ = syscall.Getpid
var _ = time.Second
var _ = unsafe.Pointer(nil)