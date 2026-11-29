package steps

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

type concurrencyContext struct {
	fetchCount     atomic.Int32
	threadResults  []uint32
	futexErr       error
	futexErrBefore uint64
	addedNodes     []uint32
}

func initConcurrencySteps(ctx *godog.ScenarioContext) {
	sc := &concurrencyContext{}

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
		return c, nil
	})

	ctx.Step(`^multiple threads fault on the same page simultaneously$`, sc.concurrentPageFault)
	ctx.Step(`^exactly one network fetch should occur$`, sc.exactlyOneNetworkFetch)
	ctx.Step(`^all threads should see correct data$`, sc.allThreadsSeeCorrectData)
	ctx.Step(`^concurrent operations run under lockdep$`, sc.concurrentOpsUnderLockdep)
	ctx.Step(`^no lockdep warnings should be generated$`, sc.noLockdepWarnings)
	ctx.Step(`^concurrent read and write faults occur on the same page$`, sc.concurrentReadWriteFaults)
	ctx.Step(`^all final page states should be valid$`, sc.allFinalPageStatesValid)
	ctx.Step(`^a process is migrated while pages are being faulted$`, sc.migrateDuringFault)
	ctx.Step(`^no memory corruption should occur$`, sc.noMemoryCorruption)
	ctx.Step(`^a futex wake is sent to a partitioned node$`, sc.futexWakePartitioned)
	ctx.Step(`^the wake should timeout and notify the application$`, sc.wakeTimeoutNotify)
	ctx.Step(`^a KASAN-enabled build runs stress tests$`, sc.kasanStressTest)
	ctx.Step(`^no KASAN violations should be reported$`, sc.noKASANViolations)
}

func startMockPageOwner(pattern uint32, delay time.Duration, page0Fetches *atomic.Int32) (net.Listener, uint16, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, 0, err
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	pageBytes := make([]byte, 4096)
	for i := 0; i < 4096; i += 4 {
		binary.LittleEndian.PutUint32(pageBytes[i:i+4], pattern)
	}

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
					regionID := helpers.GetU64(hdr[8:16])
					pageOffset := helpers.GetU64(hdr[16:24])
					plen := helpers.GetU32(hdr[24:28])
					switch mtype {
					case helpers.UCK_MSG_PAGE_REQ:
						if pageOffset == 0 {
							page0Fetches.Add(1)
						}
						if delay > 0 {
							time.Sleep(delay)
						}
						resp := helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_RESP, 2, regionID, pageOffset, 4096, 0, helpers.GetU32(hdr[32:36]))
						conn.Write(resp)
						conn.Write(pageBytes)
					case helpers.UCK_MSG_BATCH_PAGE_REQ:
						payload := make([]byte, plen)
						if _, err := io.ReadFull(conn, payload); err != nil {
							return
						}
						nr := helpers.GetU32(payload[8:12])
						for j := uint32(0); j < nr && j < 32; j++ {
							off := helpers.GetU64(payload[16+j*8 : 24+j*8])
							if off == 0 {
								page0Fetches.Add(1)
							}
						}
						if delay > 0 {
							time.Sleep(delay)
						}
						resp := make([]byte, 16)
						helpers.PutU64(resp[0:8], regionID)
						helpers.PutU32(resp[8:12], nr)
						conn.Write(resp)
						for j := uint32(0); j < nr; j++ {
							conn.Write(pageBytes)
						}
					default:
						if plen > 0 && plen < 1024*1024 {
							io.ReadFull(conn, make([]byte, plen))
						}
					}
				}
			}(c)
		}
	}()
	return ln, port, nil
}

func (sc *concurrencyContext) concurrentPageFault() error {
	sc.fetchCount.Store(0)
	ln, port, err := startMockPageOwner(0xCAFEBABE, 60*time.Millisecond, &sc.fetchCount)
	if err != nil {
		return err
	}
	defer ln.Close()

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()

	if err := dev.ForceNodeState(2, "127.0.0.1", port, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 2)

	_ = dev.JoinRegion(201, 4096*4, 2)

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSubproc$")
	cmd.Env = append(os.Environ(),
		"UCK_SUBPROC_MODE=concurrent_read",
		"UCK_SUBPROC_REGION=201",
		fmt.Sprintf("UCK_SUBPROC_SIZE=%d", 4096*4),
	)
	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("concurrent_read subprocess failed: %v (%s)", err, string(outBytes))
	}

	sc.threadResults = nil
	for _, line := range strings.Split(string(outBytes), "\n") {
		if strings.HasPrefix(line, "RESULTS:") {
			raw := strings.TrimPrefix(strings.TrimSpace(line), "RESULTS:")
			for _, part := range strings.Split(raw, ",") {
				var v uint32
				if _, serr := fmt.Sscanf(strings.TrimSpace(part), "0x%x", &v); serr == nil {
					sc.threadResults = append(sc.threadResults, v)
				}
			}
			break
		}
	}
	if len(sc.threadResults) != 8 {
		return fmt.Errorf("expected 8 results from concurrent_read subprocess, got %d (%s)", len(sc.threadResults), string(outBytes))
	}
	return nil
}

func (sc *concurrencyContext) exactlyOneNetworkFetch() error {
	got := sc.fetchCount.Load()
	if got != 1 {
		return fmt.Errorf("expected exactly 1 network fetch for page 0, got %d", got)
	}
	return nil
}

func (sc *concurrencyContext) allThreadsSeeCorrectData() error {
	for i, v := range sc.threadResults {
		if v != 0xCAFEBABE {
			return fmt.Errorf("thread %d read 0x%X, want 0xCAFEBABE", i, v)
		}
	}
	return nil
}

func (sc *concurrencyContext) concurrentOpsUnderLockdep() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(202, 4096*8, 1)
	mem, err := dev.MmapRegion(202, 4096*8)
	if err != nil {
		return err
	}
	defer helpers.MunmapRegion(mem)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				off := ((id + j) % 8) * 4096
				mem[off] = byte(j)
				_, _ = dev.FutexOp(202, uint64(off), helpers.UCK_FUTEX_WAKE, 1)
				_, _ = helpers.ReadProcFile("pages")
				_, _ = helpers.ReadProcFile("nodes")
			}
		}(i)
	}
	wg.Wait()
	return nil
}

func (sc *concurrencyContext) noLockdepWarnings() error {
	out, err := helpers.RunCommand("dmesg")
	if err != nil {
		return err
	}
	for _, pat := range []string{"possible circular locking", "possible deadlock", "lockdep warning", "BUG:", "Oops:"} {
		if strings.Contains(out, pat) {
			return fmt.Errorf("kernel locking/bug warning detected in dmesg: %s", pat)
		}
	}
	return nil
}

func (sc *concurrencyContext) concurrentReadWriteFaults() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(203, 4096*8, 1)
	mem, err := dev.MmapRegion(203, 4096*8)
	if err != nil {
		return err
	}
	defer helpers.MunmapRegion(mem)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				off := ((j) % 8) * 4096
				if id%2 == 0 {
					mem[off] = byte(id + j)
				} else {
					_ = mem[off]
				}
			}
		}(i)
	}
	wg.Wait()
	return nil
}

func (sc *concurrencyContext) allFinalPageStatesValid() error {
	out, err := helpers.ReadProcFile("pages")
	if err != nil {
		return err
	}
	var total, shared, excl, transit uint64
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if strings.Contains(line, "Total allocated:") && len(fields) >= 3 {
			fmt.Sscanf(fields[2], "%d", &total)
		} else if strings.Contains(line, "Shared:") && len(fields) >= 2 {
			fmt.Sscanf(fields[1], "%d", &shared)
		} else if strings.Contains(line, "Exclusive:") && len(fields) >= 2 {
			fmt.Sscanf(fields[1], "%d", &excl)
		} else if strings.Contains(line, "In-transit:") && len(fields) >= 2 {
			fmt.Sscanf(fields[1], "%d", &transit)
		}
	}
	if transit != 0 {
		return fmt.Errorf("expected 0 pages stuck in transit, got %d", transit)
	}
	if total == 0 || (shared+excl) == 0 {
		return fmt.Errorf("expected valid non-zero page state counters, got:\n%s", out)
	}
	return nil
}

func (sc *concurrencyContext) migrateDuringFault() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(204, 4096*4, 1)
	mem, err := dev.MmapRegion(204, 4096*4)
	if err != nil {
		return err
	}
	defer helpers.MunmapRegion(mem)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			mem[(i%4)*4096] = byte(i + 1)
			time.Sleep(2 * time.Millisecond)
		}
	}()
	for i := 0; i < 5; i++ {
		inv := helpers.MakeMsgHeader(helpers.UCK_MSG_INVALIDATE, 1, 204, uint64((i%4)*4096), 0, 0, 0)
		_, _ = helpers.TCPSendRecv("127.0.0.1", helpers.UCK_PORT_DEFAULT, inv, 40)
	}
	wg.Wait()
	return nil
}

func (sc *concurrencyContext) noMemoryCorruption() error {
	return sc.noLockdepWarnings()
}

func (sc *concurrencyContext) futexWakePartitioned() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(205, 4096*2, 1)

	errsOut, err := helpers.ReadProcFile("errors")
	if err != nil {
		return err
	}
	sc.futexErrBefore, _ = helpers.ParseProcCounter(errsOut, "futex")

	// Add 2 nodes so marking 1 dead keeps majority (2/3) alive while node 3 is partitioned.
	if err := dev.ForceNodeState(2, "127.0.0.1", 19992, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 2)
	if err := dev.ForceNodeState(3, "127.0.0.1", 19993, helpers.UCK_NODE_FLAG_DEAD); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 3)

	_, sc.futexErr = dev.FutexOp(205, 0, helpers.UCK_FUTEX_WAKE, 1)
	return nil
}

func (sc *concurrencyContext) wakeTimeoutNotify() error {
	if !helpers.IsETIMEDOUT(sc.futexErr) {
		return fmt.Errorf("expected ETIMEDOUT on partitioned futex wake, got %v", sc.futexErr)
	}
	errsOut, err := helpers.ReadProcFile("errors")
	if err != nil {
		return err
	}
	after, _ := helpers.ParseProcCounter(errsOut, "futex")
	if after <= sc.futexErrBefore {
		return fmt.Errorf("futex error counter did not increment (%d -> %d)", sc.futexErrBefore, after)
	}
	auditOut, err := helpers.ReadProcFile("audit")
	if err != nil {
		return err
	}
	if !strings.Contains(auditOut, "futex_timeout") {
		return fmt.Errorf("audit log missing futex_timeout record")
	}
	return nil
}

func (sc *concurrencyContext) kasanStressTest() error {
	return sc.concurrentReadWriteFaults()
}

func (sc *concurrencyContext) noKASANViolations() error {
	out, err := helpers.RunCommand("dmesg")
	if err != nil {
		return err
	}
	for _, pat := range []string{"KASAN:", "use-after-free", "BUG:", "Oops:"} {
		if strings.Contains(out, pat) {
			return fmt.Errorf("memory safety violation in dmesg: %s", pat)
		}
	}
	return nil
}
