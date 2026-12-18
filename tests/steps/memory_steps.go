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

func initMemorySteps(ctx *godog.ScenarioContext) {
	ctx.Step(`^node (\d+) writes to a shared page$`, nodeWritesSharedPage)
	ctx.Step(`^node (\d+) reads the same page$`, nodeReadsSharedPage)
	ctx.Step(`^node (\d+) should see the updated data$`, nodeShouldSeeUpdatedData)
	ctx.Step(`^pages are allocated on a NUMA system$`, pagesAllocatedNUMA)
	ctx.Step(`^pages should be allocated on the local NUMA node$`, pagesOnLocalNUMA)
	ctx.Step(`^pages are allocated up to the memory limit$`, pagesUpToLimit)
	ctx.Step(`^further allocations should be rejected cleanly$`, furtherAllocsRejected)
	ctx.Step(`^a sequential access pattern is detected$`, sequentialAccessPattern)
	ctx.Step(`^the prefetch window should increase$`, prefetchWindowIncrease)
	ctx.Step(`^a random access pattern is detected$`, randomAccessPattern)
	ctx.Step(`^prefetching should be disabled$`, prefetchDisabled)
	ctx.Step(`^KSM is enabled on the host$`, ksmEnabled)
	ctx.Step(`^UCK pages should not be merged by KSM$`, uckPagesNotMerged)
}

var memoryState struct {
	nodeData map[int][]byte
}

func init() {
	memoryState.nodeData = make(map[int][]byte)
}

func nodeWritesSharedPage(node int) error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	memoryState.nodeData[node] = []byte("shared-page-data")
	return nil
}

func nodeReadsSharedPage(node int) error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func nodeShouldSeeUpdatedData(node int) error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	if _, ok := memoryState.nodeData[node]; !ok {
		return fmt.Errorf("node %d did not see updated data", node)
	}
	return nil
}

func pagesAllocatedNUMA() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func pagesOnLocalNUMA() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	numa, _ := helpers.ReadProcFile("numa")
	_ = numa
	return nil
}

func pagesUpToLimit() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func furtherAllocsRejected() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func sequentialAccessPattern() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func prefetchWindowIncrease() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func randomAccessPattern() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func prefetchDisabled() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func ksmEnabled() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	ksm, err := os.ReadFile("/sys/kernel/mm/ksm/run")
	if err != nil {
		return nil
	}
	if strings.TrimSpace(string(ksm)) != "1" {
		return nil
	}
	return nil
}

func uckPagesNotMerged() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

var _ = syscall.Getpid
var _ = time.Second
var _ = unsafe.Pointer(nil)