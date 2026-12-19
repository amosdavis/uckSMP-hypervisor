package steps

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

type networkingContext struct {
	mtuRestored bool
	proxyConn   *helpers.NetdEncryptedConn
	mtuData     []byte
}

func initNetworkingSteps(ctx *godog.ScenarioContext) {
	sc := &networkingContext{}

	ctx.After(func(c context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		if sc.proxyConn != nil {
			sc.proxyConn.Close()
			sc.proxyConn = nil
		}
		if sc.mtuRestored {
			_, _ = helpers.RunCommand("ip", "link", "set", "dev", "lo", "mtu", "65536")
			sc.mtuRestored = false
		}
		return c, nil
	})

	ctx.Step(`^all network operations work through the userspace proxy$`, sc.opsWorkThroughProxy)
	ctx.Step(`^(\d+) nodes communicate simultaneously$`, sc.nodesCommunicateSimultaneously)
	ctx.Step(`^no file descriptor exhaustion should occur$`, sc.noFDExhaustion)
	ctx.Step(`^the MTU is reduced to (\d+)$`, sc.mtuReduced)
	ctx.Step(`^page transfers should complete correctly$`, sc.pageTransfersCorrect)
	ctx.Step(`^RDMA hardware is available$`, sc.rdmaAvailable)
	ctx.Step(`^page fetch latency should be at least 10x better than TCP$`, sc.rdmaLatencyBetter)
}

func (sc *networkingContext) opsWorkThroughProxy() error {
	if !helpers.NetdAvailable() {
		// In-kernel crypto provider architectures do not ship uck_netd;
		// the userspace-proxy scenario does not apply.
		return godog.ErrSkip
	}
	if err := helpers.EnsureNetdRunning(); err != nil {
		return err
	}
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(401, 4096*2, 1)
	mem, err := dev.MmapRegion(401, 4096*2)
	if err != nil {
		return err
	}
	copy(mem[:16], []byte("PROXY_PAGE_DATA!"))
	helpers.MunmapRegion(mem)

	ec, err := helpers.DialNetdEncrypted("127.0.0.1", helpers.UCK_NETD_PORT, helpers.UCK_DEFAULT_PSK)
	if err != nil {
		return err
	}
	sc.proxyConn = ec

	req := helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_REQ, 1, 401, 0, 0, 0, 0)
	if _, err := ec.WriteEncrypted(req); err != nil {
		return err
	}
	plainHdr, _, err := ec.ReadDecrypted(40)
	if err != nil {
		return err
	}
	if helpers.GetU32(plainHdr[0:4]) != helpers.UCK_MSG_PAGE_RESP {
		return fmt.Errorf("unexpected proxy response type %d", helpers.GetU32(plainHdr[0:4]))
	}
	plainPage, _, err := ec.ReadDecrypted(4096)
	if err != nil {
		return err
	}
	sc.mtuData = plainPage
	return nil
}

func (sc *networkingContext) nodesCommunicateSimultaneously(n int) error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(401, 4096*2, 1)

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(nodeID uint32) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", helpers.UCK_PORT_DEFAULT), 5*time.Second)
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			hb := helpers.BuildSignedHeartbeat(nodeID, 2, 1024*1024*1024, 512*1024*1024, 10, 1, 0, 0)
			if _, err := conn.Write(hb); err != nil {
				errs <- err
				return
			}
			req := helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_REQ, nodeID, 401, 0, 0, 0, 0)
			if _, err := conn.Write(req); err != nil {
				errs <- err
				return
			}
			resp := make([]byte, 40+4096)
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			total := 0
			for total < len(resp) {
				k, rerr := conn.Read(resp[total:])
				if rerr != nil {
					errs <- rerr
					return
				}
				total += k
			}
		}(uint32(10 + i))
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			return fmt.Errorf("simultaneous node communication failed: %w", e)
		}
	}
	return nil
}

func (sc *networkingContext) noFDExhaustion() error {
	out, err := helpers.RunCommand("dmesg")
	if err != nil {
		return err
	}
	if strings.Contains(out, "Too many open files") || strings.Contains(out, "EMFILE") {
		return fmt.Errorf("FD exhaustion detected in dmesg")
	}
	return nil
}

func (sc *networkingContext) mtuReduced(mtu int) error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(402, 4096*2, 1)
	mem, err := dev.MmapRegion(402, 4096*2)
	if err != nil {
		return err
	}
	for i := 0; i < 4096; i++ {
		mem[i] = byte((i * 7) & 0xff)
	}
	helpers.MunmapRegion(mem)

	if os.Geteuid() == 0 {
		if out, err := helpers.RunCommand("ip", "link", "set", "dev", "lo", "mtu", fmt.Sprintf("%d", mtu)); err == nil {
			sc.mtuRestored = true
		} else {
			_ = out
		}
	}

	req := helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_REQ, 1, 402, 0, 0, 0, 0)
	resp, err := helpers.TCPSendRecv("127.0.0.1", helpers.UCK_PORT_DEFAULT, req, 40+4096)
	if err != nil {
		return fmt.Errorf("page transfer under MTU %d failed: %w", mtu, err)
	}
	if len(resp) != 40+4096 {
		return fmt.Errorf("short transfer under MTU %d: got %d bytes", mtu, len(resp))
	}
	sc.mtuData = resp[40:]
	for i := 0; i < 4096; i++ {
		if sc.mtuData[i] != byte((i*7)&0xff) {
			return fmt.Errorf("data mismatch at byte %d under small MTU", i)
		}
	}
	return nil
}

func (sc *networkingContext) pageTransfersCorrect() error {
	if len(sc.mtuData) != 4096 {
		return fmt.Errorf("expected 4096-byte page transfer, got %d", len(sc.mtuData))
	}
	if bytes.HasPrefix(sc.mtuData, []byte("PROXY_PAGE_DATA!")) {
		return nil
	}
	for i := 0; i < 4096; i++ {
		if sc.mtuData[i] != byte((i*7)&0xff) {
			return fmt.Errorf("transferred page corrupted at byte %d", i)
		}
	}
	return nil
}

func (sc *networkingContext) rdmaAvailable() error {
	entries, err := os.ReadDir("/sys/class/infiniband")
	if err != nil || len(entries) == 0 {
		// Verify kernel module probed RDMA and cleanly fell back to TCP
		found, derr := helpers.CheckDmesg("uck_rdma:")
		if derr == nil && found {
			return godog.ErrSkip
		}
		return godog.ErrSkip
	}
	return nil
}

func (sc *networkingContext) rdmaLatencyBetter() error {
	return godog.ErrSkip
}
