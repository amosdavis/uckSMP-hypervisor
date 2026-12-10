package steps

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

type schedulingContext struct {
	addedNodes   []uint32
	forkCounts   map[uint32]*atomic.Int32
	cpuNodeA     uint32
	cpuNodeB     uint32
	migToLowMem  atomic.Int32
	migToHighMem atomic.Int32
	listeners    []net.Listener
}

func initSchedulingSteps(ctx *godog.ScenarioContext) {
	sc := &schedulingContext{forkCounts: make(map[uint32]*atomic.Int32)}

	ctx.After(func(c context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		for _, ln := range sc.listeners {
			ln.Close()
		}
		sc.listeners = nil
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

	ctx.Step(`^heterogeneous nodes with (\d+)-CPU and (\d+)-CPU$`, sc.heterogeneousNodes)
	ctx.Step(`^the (\d+)-CPU node should get approximately (\d+)x more forks$`, sc.moreForks)
	ctx.Step(`^a node has low CPU but high memory pressure$`, sc.lowCPUHighMem)
	ctx.Step(`^the load balancer should avoid that node$`, sc.loadBalancerAvoids)
	ctx.Step(`^high contention operations run$`, sc.highContentionOps)
	ctx.Step(`^no soft lockup warnings should appear in dmesg$`, sc.noSoftLockup)
}

func (sc *schedulingContext) startMockMigNode(nodeID, nrCPUs, initLoad uint32, totalMem, freeMem uint64, counter *atomic.Int32) (uint16, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	sc.listeners = append(sc.listeners, ln)
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	var load atomic.Uint32
	load.Store(initLoad)
	var running atomic.Uint32

	sendHB := func() {
		hb := helpers.BuildSignedHeartbeat(nodeID, nrCPUs, totalMem, freeMem, load.Load(), running.Load(), 0, 0)
		_ = helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT, hb)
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
					plen := helpers.GetU32(hdr[24:28])
					epoch := helpers.GetU32(hdr[32:36])
					if plen > 0 && plen < 16*1024*1024 {
						io.ReadFull(conn, make([]byte, plen))
					}
					switch mtype {
					case helpers.UCK_MSG_MIGRATE_REQ:
						counter.Add(1)
						load.Add(2)
						running.Add(1)
						go sendHB()
						conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_ACCEPT, nodeID, 0, 0, 0, 0, epoch))
					case helpers.UCK_MSG_MIGRATE_DONE:
						conn.Write(helpers.MakeMsgHeader(helpers.UCK_MSG_MIGRATE_DONE, nodeID, 0, 0, 0, 0, epoch))
					}
				}
			}(c)
		}
	}()

	return port, nil
}

func (sc *schedulingContext) heterogeneousNodes(cpuA, cpuB int) error {
	sc.cpuNodeA = 2
	sc.cpuNodeB = 3
	cA := &atomic.Int32{}
	cB := &atomic.Int32{}
	sc.forkCounts[uint32(cpuA)] = cA
	sc.forkCounts[uint32(cpuB)] = cB

	pA, err := sc.startMockMigNode(sc.cpuNodeA, uint32(cpuA), 0, 1024*1024*1024, 512*1024*1024, cA)
	if err != nil {
		return err
	}
	pB, err := sc.startMockMigNode(sc.cpuNodeB, uint32(cpuB), 0, 1024*1024*1024, 512*1024*1024, cB)
	if err != nil {
		return err
	}

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.ForceNodeState(sc.cpuNodeA, "127.0.0.1", pA, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, sc.cpuNodeA)
	if err := dev.ForceNodeState(sc.cpuNodeB, "127.0.0.1", pB, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, sc.cpuNodeB)

	_ = helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT,
		helpers.BuildSignedHeartbeat(sc.cpuNodeA, uint32(cpuA), 1024*1024*1024, 512*1024*1024, 0, 0, 0, 0))
	_ = helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT,
		helpers.BuildSignedHeartbeat(sc.cpuNodeB, uint32(cpuB), 1024*1024*1024, 512*1024*1024, 0, 0, 0, 0))
	time.Sleep(150 * time.Millisecond)

	smpPath := helpers.FindTool("uck_smp")
	if smpPath == "" {
		return fmt.Errorf("uck_smp binary not found")
	}
	// Spawn 13 spaced forks (1st stays local; 12 distributed)
	out, err := helpers.RunCommand(smpPath, "sh", "-c",
		"i=0; while [ $i -lt 13 ]; do sleep 0.5 & sleep 0.08; i=$((i+1)); done; wait")
	if err != nil {
		return fmt.Errorf("uck_smp workload failed: %v (%s)", err, out)
	}
	time.Sleep(200 * time.Millisecond)
	return nil
}

func (sc *schedulingContext) moreForks(cpuNode, multiplier int) error {
	high := sc.forkCounts[uint32(cpuNode)].Load()
	var low int32
	for k, v := range sc.forkCounts {
		if k != uint32(cpuNode) {
			low = v.Load()
		}
	}
	if high == 0 || high < low*int32(multiplier) {
		return fmt.Errorf("expected %d-CPU node to get >= %dx more forks (got high=%d low=%d)", cpuNode, multiplier, high, low)
	}
	return nil
}

func (sc *schedulingContext) lowCPUHighMem() error {
	sc.migToHighMem.Store(0)
	sc.migToLowMem.Store(0)

	// Node 2: low CPU (load=1), 99% memory pressure
	pHighMem, err := sc.startMockMigNode(2, 2, 1, 1024*1024*1024, 10*1024*1024, &sc.migToHighMem)
	if err != nil {
		return err
	}
	// Node 3: slightly higher CPU (load=2), 10% memory pressure
	pLowMem, err := sc.startMockMigNode(3, 2, 2, 1024*1024*1024, 920*1024*1024, &sc.migToLowMem)
	if err != nil {
		return err
	}

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.ForceNodeState(2, "127.0.0.1", pHighMem, helpers.UCK_NODE_FLAG_ALIVE|helpers.UCK_NODE_FLAG_HIGH_MEM); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 2)
	if err := dev.ForceNodeState(3, "127.0.0.1", pLowMem, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 3)

	_ = helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT,
		helpers.BuildSignedHeartbeat(2, 2, 1024*1024*1024, 10*1024*1024, 1, 1, 0, 0))
	_ = helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT,
		helpers.BuildSignedHeartbeat(3, 2, 1024*1024*1024, 920*1024*1024, 2, 1, 0, 0))
	return nil
}

func (sc *schedulingContext) loadBalancerAvoids() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root required for load balancer scheduling test")
	}

	targetCmd := exec.Command("sleep", "30")
	if err := targetCmd.Start(); err != nil {
		return err
	}
	defer func() {
		if targetCmd.Process != nil {
			_ = targetCmd.Process.Kill()
			_ = targetCmd.Wait()
		}
	}()
	time.Sleep(50 * time.Millisecond)

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()

	sreq := helpers.SMPReq{PID: uint32(targetCmd.Process.Pid)}
	if err := dev.Ioctl(helpers.UCK_IOC_ENABLE_SMP, unsafe.Pointer(&sreq)); err != nil {
		return fmt.Errorf("enable smp for target failed: %w", err)
	}

	// Keep 2 background goroutines runnable so local load exceeds 1.5x avg_load
	stopBusy := make(chan struct{})
	defer close(stopBusy)
	for i := 0; i < 2; i++ {
		go func() {
			for {
				select {
				case <-stopBusy:
					return
				default:
				}
			}
		}()
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if sc.migToHighMem.Load() > 0 {
			return fmt.Errorf("load balancer targeted high-memory-pressure node 2")
		}
		if sc.migToLowMem.Load() > 0 {
			return nil
		}
		// Refresh heartbeats so nodes stay alive during 15s wait
		_ = helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT,
			helpers.BuildSignedHeartbeat(2, 2, 1024*1024*1024, 10*1024*1024, 1, 1, 0, 0))
		_ = helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT,
			helpers.BuildSignedHeartbeat(3, 2, 1024*1024*1024, 920*1024*1024, 2, 1, 0, 0))
		time.Sleep(1 * time.Second)
	}
	return fmt.Errorf("load balancer did not migrate to low-memory-pressure node 3 within timeout")
}

func (sc *schedulingContext) highContentionOps() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	_ = dev.CreateRegion(701, 4096*4, 1)
	mem, err := dev.MmapRegion(701, 4096*4)
	if err != nil {
		return err
	}
	defer helpers.MunmapRegion(mem)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				mem[(j%4)*4096] = byte(id ^ j)
				_, _ = dev.GetCluster()
				_, _ = dev.FutexOp(701, 0, helpers.UCK_FUTEX_WAKE, 1)
			}
		}(i)
	}
	wg.Wait()
	return nil
}

func (sc *schedulingContext) noSoftLockup() error {
	out, err := helpers.RunCommand("dmesg")
	if err != nil {
		return err
	}
	if strings.Contains(out, "BUG: soft lockup") {
		return fmt.Errorf("soft lockup detected in dmesg")
	}
	return nil
}
