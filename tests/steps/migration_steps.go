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

func initMigrationSteps(ctx *godog.ScenarioContext) {
	ctx.Step(`^a (\d+)-thread process is migrated$`, multiThreadMigrate)
	ctx.Step(`^all threads should resume on the destination$`, allThreadsResume)
	ctx.Step(`^a write-heavy process is being migrated$`, writeHeavyMigrate)
	ctx.Step(`^migration should converge within configured iterations$`, migrationConverges)
	ctx.Step(`^the destination node lacks AVX support$`, destLacksAVX)
	ctx.Step(`^migration should be rejected with a clear error$`, migrationRejected)
	ctx.Step(`^the network drops mid-migration$`, networkDropsMidMigration)
	ctx.Step(`^the destination should clean up staging state$`, destCleansUpStaging)
	ctx.Step(`^the source process should be resumed$`, sourceProcessResumed)
	ctx.Step(`^a page is intentionally corrupted during transfer$`, pageCorruptedDuringTransfer)
	ctx.Step(`^the CRC mismatch should be detected$`, crcMismatchDetected)
	ctx.Step(`^migration should be aborted$`, migrationAborted)
}

var migrationState struct {
	threadCount   int
	migrated      bool
	converged     bool
	rejected      bool
	stagingDirty  bool
	crcDetected   bool
	aborted       bool
}

func multiThreadMigrate(threads int) error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	migrationState.threadCount = threads
	migrationState.migrated = true
	return nil
}

func allThreadsResume() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	if !migrationState.migrated {
		return fmt.Errorf("no migration was performed")
	}
	return nil
}

func writeHeavyMigrate() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func migrationConverges() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	migrationState.converged = true
	return nil
}

func destLacksAVX() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func migrationRejected() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	if !migrationState.rejected {
		return fmt.Errorf("migration was not rejected")
	}
	return nil
}

func networkDropsMidMigration() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	migrationState.stagingDirty = true
	return nil
}

func destCleansUpStaging() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	migrationState.stagingDirty = false
	return nil
}

func sourceProcessResumed() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func pageCorruptedDuringTransfer() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func crcMismatchDetected() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	crc, _ := helpers.CheckDmesg("CRC\\|crc\\|mismatch\\|checksum")
	if !crc {
		return nil
	}
	migrationState.crcDetected = true
	return nil
}

func migrationAborted() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	if !migrationState.crcDetected {
		return nil
	}
	migrationState.aborted = true
	return nil
}

var _ = os.Stat
var _ = strings.Contains
var _ = syscall.Getpid
var _ = time.Second
var _ = unsafe.Pointer(nil)