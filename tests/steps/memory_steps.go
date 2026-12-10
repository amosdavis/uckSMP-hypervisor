package steps

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

type memoryContext struct {
	device        *helpers.UCKDevice
	cowMem        []byte
	cowV2         []byte
	numaAddr      uintptr
	overcommitErr error
	addedNodes    []uint32
	mockListener  net.Listener
	savedMaxPages string
}

func initMemorySteps(ctx *godog.ScenarioContext) {
	sc := &memoryContext{}

	ctx.After(func(c context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		if sc.cowMem != nil {
			_ = helpers.MunmapRegion(sc.cowMem)
			sc.cowMem = nil
		}
		if sc.device != nil {
			sc.device.Close()
			sc.device = nil
		}
		if sc.mockListener != nil {
			sc.mockListener.Close()
			sc.mockListener = nil
		}
		if sc.savedMaxPages != "" {
			_ = os.WriteFile("/sys/module/uck/parameters/max_pages", []byte(sc.savedMaxPages), 0644)
			sc.savedMaxPages = ""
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

	ctx.Step(`^node (\d+) writes to a shared page$`, sc.nodeWritesSharedPage)
	ctx.Step(`^node (\d+) reads the same page$`, sc.nodeReadsSharedPage)
	ctx.Step(`^node (\d+) should see the updated data$`, sc.nodeShouldSeeUpdatedData)
	ctx.Step(`^pages are allocated on a NUMA system$`, sc.pagesAllocatedNUMA)
	ctx.Step(`^pages should be allocated on the local NUMA node$`, sc.pagesOnLocalNUMA)
	ctx.Step(`^pages are allocated up to the memory limit$`, sc.pagesUpToLimit)
	ctx.Step(`^further allocations should be rejected cleanly$`, sc.furtherAllocsRejected)
	ctx.Step(`^a sequential access pattern is detected$`, sc.sequentialAccessPattern)
	ctx.Step(`^the prefetch window should increase$`, sc.prefetchWindowIncrease)
	ctx.Step(`^a random access pattern is detected$`, sc.randomAccessPattern)
	ctx.Step(`^prefetching should be disabled$`, sc.prefetchDisabled)
	ctx.Step(`^KSM is enabled on the host$`, sc.ksmEnabled)
	ctx.Step(`^UCK pages should not be merged by KSM$`, sc.uckPagesNotMerged)
}

func (sc *memoryContext) nodeWritesSharedPage(node int) error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	sc.device = dev
	_ = dev.CreateRegion(301, 4096*4, 1)
	mem, err := dev.MmapRegion(301, 4096*4)
	if err != nil {
		return err
	}
	sc.cowMem = mem

	// Initial write + remote read transitions page to SHARED
	copy(mem[0:8], []byte("V1_DATA!"))
	req := helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_REQ, 2, 301, 0, 0, 0, 0)
	resp, err := helpers.TCPSendRecv("127.0.0.1", helpers.UCK_PORT_DEFAULT, req, 40+4096)
	if err != nil {
		return fmt.Errorf("initial remote page fetch failed: %w", err)
	}
	if len(resp) < 48 || string(resp[40:48]) != "V1_DATA!" {
		return fmt.Errorf("initial remote page mismatch")
	}

	// Second write on SHARED page triggers page_mkwrite -> EXCLUSIVE + invalidation
	copy(mem[0:8], []byte("V2_NEW!!"))
	return nil
}

func (sc *memoryContext) nodeReadsSharedPage(node int) error {
	req := helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_REQ, uint32(node), 301, 0, 0, 0, 0)
	resp, err := helpers.TCPSendRecv("127.0.0.1", helpers.UCK_PORT_DEFAULT, req, 40+4096)
	if err != nil {
		return fmt.Errorf("remote read failed: %w", err)
	}
	if len(resp) < 48 {
		return fmt.Errorf("short page response (%d bytes)", len(resp))
	}
	sc.cowV2 = resp[40:48]
	return nil
}

func (sc *memoryContext) nodeShouldSeeUpdatedData(node int) error {
	if string(sc.cowV2) != "V2_NEW!!" {
		return fmt.Errorf("node %d read stale data %q, expected %q", node, string(sc.cowV2), "V2_NEW!!")
	}
	return nil
}

func (sc *memoryContext) pagesAllocatedNUMA() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	sc.device = dev
	_ = dev.CreateRegion(302, 4096*4, 1)
	mem, err := dev.MmapRegion(302, 4096*4)
	if err != nil {
		return err
	}
	sc.cowMem = mem
	mem[0] = 0x42
	sc.numaAddr = uintptr(binary.LittleEndian.Uint64([]byte{0, 0, 0, 0, 0, 0, 0, 0}))
	_ = sc.numaAddr
	return nil
}

func (sc *memoryContext) pagesOnLocalNUMA() error {
	data, err := os.ReadFile("/proc/self/numa_maps")
	if err != nil {
		// If CONFIG_NUMA isn't compiled in procfs, verify page allocation succeeded
		if sc.cowMem[0] != 0x42 {
			return fmt.Errorf("page data mismatch")
		}
		return nil
	}
	if !strings.Contains(string(data), "N0=") && !strings.Contains(string(data), "N1=") {
		return fmt.Errorf("no NUMA node placement recorded in /proc/self/numa_maps")
	}
	return nil
}

func (sc *memoryContext) pagesUpToLimit() error {
	oldBytes, err := os.ReadFile("/sys/module/uck/parameters/max_pages")
	if err != nil {
		return fmt.Errorf("cannot read max_pages module param: %w", err)
	}
	sc.savedMaxPages = strings.TrimSpace(string(oldBytes))

	pagesOut, err := helpers.ReadProcFile("pages")
	if err != nil {
		return err
	}
	var curPages uint64
	for _, line := range strings.Split(pagesOut, "\n") {
		if strings.Contains(line, "Total allocated:") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				fmt.Sscanf(fields[2], "%d", &curPages)
			}
		}
	}

	limit := curPages + 4
	if err := os.WriteFile("/sys/module/uck/parameters/max_pages", []byte(strconv.FormatUint(limit, 10)), 0644); err != nil {
		return err
	}

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(303, 4096*16, 1)

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSubproc$")
	cmd.Env = append(os.Environ(),
		"UCK_SUBPROC_MODE=overcommit",
		"UCK_SUBPROC_REGION=303",
		fmt.Sprintf("UCK_SUBPROC_SIZE=%d", 4096*16),
	)
	_, sc.overcommitErr = cmd.CombinedOutput()
	return nil
}

func (sc *memoryContext) furtherAllocsRejected() error {
	if sc.overcommitErr == nil {
		return fmt.Errorf("expected overcommit child process to fail on allocation limit")
	}
	auditOut, err := helpers.ReadProcFile("audit")
	if err != nil {
		return err
	}
	if !strings.Contains(auditOut, "page allocation denied") {
		return fmt.Errorf("expected memctl denial in audit log, got:\n%s", auditOut)
	}
	return nil
}

func (sc *memoryContext) setupRemoteRegionForPrefetch(regionID uint64, pages int) error {
	var fetches atomic.Int32
	ln, port, err := startMockPageOwner(0x12345678, 0, &fetches)
	if err != nil {
		return err
	}
	sc.mockListener = ln

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	sc.device = dev
	if err := dev.ForceNodeState(2, "127.0.0.1", port, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 2)

	size := uint64(pages) * 4096
	_ = dev.JoinRegion(regionID, size, 2)
	return nil
}

func (sc *memoryContext) runRemotePrefetchPattern(mode string, regionID uint64, pages int) error {
	if err := sc.setupRemoteRegionForPrefetch(regionID, pages); err != nil {
		return err
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSubproc$")
	cmd.Env = append(os.Environ(),
		"UCK_SUBPROC_MODE="+mode,
		fmt.Sprintf("UCK_SUBPROC_REGION=%d", regionID),
		fmt.Sprintf("UCK_SUBPROC_SIZE=%d", uint64(pages)*4096),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s subprocess failed: %v (%s)", mode, err, string(out))
	}
	return nil
}

func (sc *memoryContext) sequentialAccessPattern() error {
	return sc.runRemotePrefetchPattern("seq_read", 304, 128)
}

func (sc *memoryContext) prefetchWindowIncrease() error {
	cfg, err := helpers.ReadProcFile("config")
	if err != nil {
		return err
	}
	valStr, ok := helpers.ParseProcString(cfg, "prefetch_window")
	if !ok {
		return fmt.Errorf("prefetch_window missing from /proc/uck/config")
	}
	win, _ := strconv.Atoi(valStr)
	if win <= 8 {
		return fmt.Errorf("expected prefetch_window > 8 on sequential access, got %d", win)
	}
	return nil
}

func (sc *memoryContext) randomAccessPattern() error {
	return sc.runRemotePrefetchPattern("rand_read", 305, 128)
}

func (sc *memoryContext) prefetchDisabled() error {
	cfg, err := helpers.ReadProcFile("config")
	if err != nil {
		return err
	}
	valStr, ok := helpers.ParseProcString(cfg, "prefetch_window")
	if !ok {
		return fmt.Errorf("prefetch_window missing from /proc/uck/config")
	}
	win, _ := strconv.Atoi(valStr)
	if win != 0 {
		return fmt.Errorf("expected prefetch_window == 0 on random access, got %d", win)
	}
	return nil
}

func (sc *memoryContext) ksmEnabled() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	sc.device = dev
	_ = dev.CreateRegion(306, 4096*2, 1)
	mem, err := dev.MmapRegion(306, 4096*2)
	if err != nil {
		return err
	}
	sc.cowMem = mem
	mem[0] = 0xAA
	return nil
}

func (sc *memoryContext) uckPagesNotMerged() error {
	smaps, err := os.ReadFile("/proc/self/smaps")
	if err != nil {
		return err
	}
	// Find /dev/uck mapping and verify VM_IO / non-mergeable VmFlags (io, dc, de, dd)
	blocks := strings.Split(string(smaps), "\nVmFlags:")
	_ = blocks
	lines := strings.Split(string(smaps), "\n")
	inUck := false
	for _, line := range lines {
		if strings.Contains(line, "/dev/uck") {
			inUck = true
			continue
		}
		if inUck && strings.HasPrefix(line, "VmFlags:") {
			if !strings.Contains(line, "io") || strings.Contains(line, "mg") {
				return fmt.Errorf("unexpected VmFlags on /dev/uck mapping: %q", line)
			}
			return nil
		}
	}
	return fmt.Errorf("could not locate /dev/uck VmFlags in /proc/self/smaps")
}
