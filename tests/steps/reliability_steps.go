package steps

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/cucumber/godog"
	"github.com/uckSMP/tests/helpers"
)

type reliabilityContext struct {
	addedNodes   []uint32
	childErr     error
	degradedErr  error
	epochBefore  uint32
	authBefore   uint64
	savedHB      string
	hbNodeID     uint32
	smpOut       string
	smpErr       error
	closedPort   uint16
}

func initReliabilitySteps(ctx *godog.ScenarioContext) {
	sc := &reliabilityContext{}

	ctx.After(func(c context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		if sc.savedHB != "" {
			_ = os.WriteFile("/sys/module/uck/parameters/heartbeat_interval_ms", []byte(sc.savedHB), 0644)
			sc.savedHB = ""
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

	ctx.Step(`^a remote node dies$`, sc.remoteNodeDies)
	ctx.Step(`^processes accessing dead node pages should receive SIGSEGV$`, sc.processesSIGSEGV)
	ctx.Step(`^the load balancer should stop targeting the dead node$`, sc.loadBalancerStopsDeadNode)
	ctx.Step(`^a (\d+)-node cluster has a network partition isolating (\d+) node$`, sc.networkPartition)
	ctx.Step(`^the isolated node should enter degraded mode$`, sc.isolatedNodeDegraded)
	ctx.Step(`^a dead node returns to the cluster$`, sc.deadNodeReturns)
	ctx.Step(`^it must re-join with the current epoch$`, sc.mustReJoinWithEpoch)
	ctx.Step(`^stale messages from the old epoch are rejected$`, sc.staleMessagesRejected)
	ctx.Step(`^a page owner is slow to respond$`, sc.pageOwnerSlowToRespond)
	ctx.Step(`^the fetch should retry (\d+) times$`, sc.fetchShouldRetry)
	ctx.Step(`^on final failure return SIGSEGV$`, sc.finalFailureSIGSEGV)
	ctx.Step(`^one heartbeat is delayed$`, sc.oneHeartbeatDelayed)
	ctx.Step(`^the node should remain marked as alive$`, sc.nodeRemainsAlive)
	ctx.Step(`^three consecutive heartbeats are missed$`, sc.threeConsecutiveMissed)
	ctx.Step(`^the node should be marked as dead$`, sc.nodeMarkedDead)
	ctx.Step(`^a node is at maximum task capacity$`, sc.nodeAtMaxTasks)
	ctx.Step(`^new fork distribution should keep the process local$`, sc.forkKeepsLocal)
}

func (sc *reliabilityContext) remoteNodeDies() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.ForceNodeState(5, "127.0.0.1", 19995, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 5)
	_ = dev.JoinRegion(501, 4096*2, 5)

	// Mark node 5 dead
	if err := dev.ForceNodeState(5, "127.0.0.1", 19995, helpers.UCK_NODE_FLAG_DEAD); err != nil {
		return err
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSubproc$")
	cmd.Env = append(os.Environ(),
		"UCK_SUBPROC_MODE=read",
		"UCK_SUBPROC_REGION=501",
		"UCK_SUBPROC_SIZE=8192",
	)
	_, sc.childErr = cmd.CombinedOutput()
	return nil
}

func (sc *reliabilityContext) processesSIGSEGV() error {
	if sc.childErr == nil {
		return fmt.Errorf("expected child process accessing dead node page to fail with SIGSEGV/SIGBUS")
	}
	return nil
}

func (sc *reliabilityContext) loadBalancerStopsDeadNode() error {
	out, err := helpers.ReadProcFile("nodes")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 7 && fields[0] == "5" {
			if fields[6] != "no" {
				return fmt.Errorf("dead node 5 still marked ALIVE=%s", fields[6])
			}
			return nil
		}
	}
	return fmt.Errorf("node 5 missing from /proc/uck/nodes:\n%s", out)
}

func (sc *reliabilityContext) networkPartition(total, isolated int) error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()

	// Configure a 3-node cluster: local (1) + node 2 + node 3
	if err := dev.ForceNodeState(2, "127.0.0.1", 19992, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 2)
	if err := dev.ForceNodeState(3, "127.0.0.1", 19993, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 3)

	// Partition isolates node 1 (both peers unreachable -> 1/3 alive < threshold 2)
	if err := dev.ForceNodeState(2, "", 0, helpers.UCK_NODE_FLAG_DEAD); err != nil {
		return err
	}
	if err := dev.ForceNodeState(3, "", 0, helpers.UCK_NODE_FLAG_DEAD); err != nil {
		return err
	}

	sc.degradedErr = dev.CreateRegion(503, 4096, 1)
	return nil
}

func (sc *reliabilityContext) isolatedNodeDegraded() error {
	cfg, err := helpers.ReadProcFile("config")
	if err != nil {
		return err
	}
	state, ok := helpers.ParseProcString(cfg, "quorum_state")
	if !ok || state != "degraded" {
		return fmt.Errorf("expected quorum_state=degraded, got %q", state)
	}
	if !helpers.IsEACCES(sc.degradedErr) {
		return fmt.Errorf("expected EACCES when creating region in degraded mode, got %v", sc.degradedErr)
	}
	return nil
}

func (sc *reliabilityContext) deadNodeReturns() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.ForceNodeState(2, "127.0.0.1", 19992, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 2)
	// Trigger death so epoch advances beyond 1
	if err := dev.ForceNodeState(2, "", 0, helpers.UCK_NODE_FLAG_DEAD); err != nil {
		return err
	}

	cfg, err := helpers.ReadProcFile("config")
	if err != nil {
		return err
	}
	epStr, _ := helpers.ParseProcString(cfg, "cluster_epoch")
	var ep uint32
	fmt.Sscanf(epStr, "%d", &ep)
	sc.epochBefore = ep
	if sc.epochBefore < 2 {
		return fmt.Errorf("expected cluster_epoch >= 2 after failure, got %d", sc.epochBefore)
	}
	return nil
}

func (sc *reliabilityContext) mustReJoinWithEpoch() error {
	// Send UCK_MSG_NODE_ANNOUNCE with stale epoch=1; expect flags=1 (rejected) and current epoch in ACK
	msg := make([]byte, 40+96)
	copy(msg[0:40], helpers.MakeMsgHeader(helpers.UCK_MSG_NODE_ANNOUNCE, 2, 0, 0, 96, 0, 1))
	ann := msg[40:]
	helpers.PutU32(ann[0:4], 2)
	helpers.PutU32(ann[4:8], helpers.IPToUint32("127.0.0.1"))
	ann[8] = 0x1e
	ann[9] = 0x4e
	helpers.PutU32(ann[88:92], 1) // stale epoch=1

	resp, err := helpers.TCPSendRecv("127.0.0.1", helpers.UCK_PORT_DEFAULT, msg, 40+96)
	if err != nil {
		return err
	}
	if len(resp) < 40 || helpers.GetU32(resp[0:4]) != helpers.UCK_MSG_NODE_ANNOUNCE_ACK {
		return fmt.Errorf("expected UCK_MSG_NODE_ANNOUNCE_ACK")
	}
	if helpers.GetU32(resp[28:32]) != 1 {
		return fmt.Errorf("expected stale node announce rejection flag=1, got %d", helpers.GetU32(resp[28:32]))
	}
	if helpers.GetU32(resp[32:36]) < sc.epochBefore {
		return fmt.Errorf("expected ACK to advertise epoch >= %d, got %d", sc.epochBefore, helpers.GetU32(resp[32:36]))
	}
	return nil
}

func (sc *reliabilityContext) staleMessagesRejected() error {
	errsOut, err := helpers.ReadProcFile("errors")
	if err != nil {
		return err
	}
	sc.authBefore, _ = helpers.ParseProcCounter(errsOut, "auth")

	hdr := helpers.MakeMsgHeader(helpers.UCK_MSG_PAGE_REQ, 2, 100, 0, 0, 0, 1) // stale epoch 1
	if err := helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT, hdr); err != nil {
		return err
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		out, err := helpers.ReadProcFile("errors")
		if err == nil {
			after, _ := helpers.ParseProcCounter(out, "auth")
			if after > sc.authBefore {
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("stale epoch message was not counted in auth errors")
}

func (sc *reliabilityContext) pageOwnerSlowToRespond() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	sc.closedPort = uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close() // closed port causes connect/fetch retry loop

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.ForceNodeState(6, "127.0.0.1", sc.closedPort, helpers.UCK_NODE_FLAG_ALIVE); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 6)
	_ = dev.JoinRegion(502, 4096*2, 6)

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSubproc$")
	cmd.Env = append(os.Environ(),
		"UCK_SUBPROC_MODE=read",
		"UCK_SUBPROC_REGION=502",
		"UCK_SUBPROC_SIZE=8192",
	)
	_, sc.childErr = cmd.CombinedOutput()
	return nil
}

func (sc *reliabilityContext) fetchShouldRetry(n int) error {
	out, err := helpers.RunCommand("dmesg")
	if err != nil {
		return err
	}
	want := fmt.Sprintf("attempt %d/%d", n, n)
	if !strings.Contains(out, want) {
		return fmt.Errorf("expected retry log %q in dmesg", want)
	}
	return nil
}

func (sc *reliabilityContext) finalFailureSIGSEGV() error {
	if sc.childErr == nil {
		return fmt.Errorf("expected SIGSEGV/SIGBUS on final fetch failure")
	}
	return nil
}

func (sc *reliabilityContext) oneHeartbeatDelayed() error {
	oldBytes, err := os.ReadFile("/sys/module/uck/parameters/heartbeat_interval_ms")
	if err != nil {
		return err
	}
	sc.savedHB = strings.TrimSpace(string(oldBytes))
	if err := os.WriteFile("/sys/module/uck/parameters/heartbeat_interval_ms", []byte("300"), 0644); err != nil {
		return err
	}
	time.Sleep(400 * time.Millisecond)

	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	sc.hbNodeID = 7
	if err := dev.AddNode(sc.hbNodeID, "127.0.0.1", 19997); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, sc.hbNodeID)

	hb := helpers.BuildSignedHeartbeat(sc.hbNodeID, 2, 1024*1024*1024, 512*1024*1024, 10, 1, 0, 0)
	if err := helpers.TCPSend("127.0.0.1", helpers.UCK_PORT_DEFAULT, hb); err != nil {
		return err
	}
	// Wait ~1 missed heartbeat interval (350ms -> suspect, still alive)
	time.Sleep(350 * time.Millisecond)
	return nil
}

func (sc *reliabilityContext) nodeRemainsAlive() error {
	out, err := helpers.ReadProcFile("nodes")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 7 && fields[0] == fmt.Sprintf("%d", sc.hbNodeID) {
			if fields[6] != "yes" {
				return fmt.Errorf("node %d prematurely marked dead on 1 missed heartbeat", sc.hbNodeID)
			}
			return nil
		}
	}
	return fmt.Errorf("node %d missing from /proc/uck/nodes", sc.hbNodeID)
}

func (sc *reliabilityContext) threeConsecutiveMissed() error {
	time.Sleep(1600 * time.Millisecond)
	return nil
}

func (sc *reliabilityContext) nodeMarkedDead() error {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		out, err := helpers.ReadProcFile("nodes")
		if err == nil {
			for _, line := range strings.Split(out, "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 7 && fields[0] == fmt.Sprintf("%d", sc.hbNodeID) && fields[6] == "no" {
					return nil
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	out, _ := helpers.ReadProcFile("nodes")
	return fmt.Errorf("node %d was not marked dead after 3 missed heartbeats:\n%s", sc.hbNodeID, out)
}

func (sc *reliabilityContext) nodeAtMaxTasks() error {
	dev, err := helpers.OpenUCK()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.ForceNodeState(2, "127.0.0.1", 19992, helpers.UCK_NODE_FLAG_ALIVE|helpers.UCK_NODE_FLAG_MAX_TASKS); err != nil {
		return err
	}
	sc.addedNodes = append(sc.addedNodes, 2)

	smpPath := helpers.FindTool("uck_smp")
	if smpPath == "" {
		return fmt.Errorf("uck_smp binary not found")
	}
	sc.smpOut, sc.smpErr = helpers.RunCommand(smpPath, "sh", "-c", "sleep 0.05 & sleep 0.05 & wait")
	return nil
}

func (sc *reliabilityContext) forkKeepsLocal() error {
	if sc.smpErr != nil {
		return fmt.Errorf("uck_smp failed: %v (%s)", sc.smpErr, sc.smpOut)
	}
	found, err := helpers.CheckDmesg("keeping fork local")
	if err != nil || !found {
		return fmt.Errorf("expected 'keeping fork local' in dmesg when target at max tasks")
	}
	return nil
}
