package steps

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

// TestHelperSubproc is invoked as a child process with dropped UID/GID or
// fault-isolation (e.g. testing mmap ACL denial or page-fault SIGSEGV/OOM).
func TestHelperSubproc(t *testing.T) {
	mode := os.Getenv("UCK_SUBPROC_MODE")
	if mode == "" {
		return
	}
	if mode == "sleep_mt" {
		n, _ := strconv.Atoi(os.Getenv("UCK_SUBPROC_THREADS"))
		if n < 4 {
			n = 4
		}
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runtime.LockOSThread()
				time.Sleep(15 * time.Second)
			}()
		}
		wg.Wait()
		os.Exit(0)
	}
	ridStr := os.Getenv("UCK_SUBPROC_REGION")
	rid, err := strconv.ParseUint(ridStr, 10, 64)
	if err != nil {
		t.Fatalf("invalid region id %q: %v", ridStr, err)
	}
	sizeStr := os.Getenv("UCK_SUBPROC_SIZE")
	size, err := strconv.ParseUint(sizeStr, 10, 64)
	if err != nil || size == 0 {
		size = 4096 * 4
	}

	dev, err := helpers.OpenUCK()
	if err != nil {
		fmt.Fprintf(os.Stderr, "open failed: %v\n", err)
		os.Exit(2)
	}
	defer dev.Close()

	mem, err := dev.MmapRegion(rid, size)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mmap failed: %v\n", err)
		os.Exit(13) // EACCES / mmap error
	}
	defer helpers.MunmapRegion(mem)

	switch mode {
	case "mmap":
		os.Exit(0)
	case "read":
		var sum uint64
		for i := 0; i < len(mem); i += 4096 {
			sum += uint64(mem[i])
		}
		fmt.Printf("SUM:%d\n", sum)
		os.Exit(0)
	case "overcommit":
		pages := int(size / 4096)
		for i := 0; i < pages; i++ {
			mem[i*4096] = byte(i + 1)
		}
		os.Exit(0)
	case "concurrent_read":
		const workers = 8
		runtime.GOMAXPROCS(workers + 4)
		results := make([]uint32, workers)
		var ready atomic.Int32
		var goFlag atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				ready.Add(1)
				for goFlag.Load() == 0 {
					runtime.Gosched()
				}
				results[idx] = binary.LittleEndian.Uint32(mem[0:4])
			}(i)
		}
		for ready.Load() < workers {
			runtime.Gosched()
		}
		goFlag.Store(1)
		wg.Wait()
		parts := make([]string, workers)
		for i, v := range results {
			parts[i] = fmt.Sprintf("0x%08X", v)
		}
		fmt.Printf("RESULTS:%s\n", strings.Join(parts, ","))
		os.Exit(0)
	case "seq_read":
		var sum uint64
		for p := 0; p < 90 && (p+1)*4096 <= len(mem); p++ {
			sum += uint64(mem[p*4096])
		}
		fmt.Printf("SUM:%d\n", sum)
		os.Exit(0)
	case "rand_read":
		var sum uint64
		jumps := []int{90, 5, 110, 2, 75, 19, 102, 1, 60, 12}
		for _, p := range jumps {
			if (p+1)*4096 <= len(mem) {
				sum += uint64(mem[p*4096])
			}
		}
		fmt.Printf("SUM:%d\n", sum)
		os.Exit(0)
	}
}

func TestFeatures(t *testing.T) {
	if os.Getenv("UCK_SUBPROC_MODE") != "" {
		return
	}
	runtime.GOMAXPROCS(64)
	suite := godog.TestSuite{
		ScenarioInitializer: InitializeScenario,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"../features"},
			TestingT: t,
		},
	}

	if suite.Run() != 0 {
		t.Fatal("non-zero status returned, failed to run feature tests")
	}
}

func InitializeScenario(ctx *godog.ScenarioContext) {
	// Security steps
	initSecuritySteps(ctx)
	// Concurrency steps
	initConcurrencySteps(ctx)
	// Reliability steps
	initReliabilitySteps(ctx)
	// Memory steps
	initMemorySteps(ctx)
	// Migration steps
	initMigrationSteps(ctx)
	// Networking steps
	initNetworkingSteps(ctx)
	// Scheduling steps
	initSchedulingSteps(ctx)
	// Operational steps
	initOperationalSteps(ctx)
	// Architecture steps
	initArchitectureSteps(ctx)
}
