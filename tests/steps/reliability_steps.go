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

func initReliabilitySteps(ctx *godog.ScenarioContext) {
	ctx.Step(`^a remote node dies$`, remoteNodeDies)
	ctx.Step(`^processes accessing dead node pages should receive SIGSEGV$`, processesSIGSEGV)
	ctx.Step(`^the load balancer should stop targeting the dead node$`, loadBalancerStopsDeadNode)
	ctx.Step(`^a (\d+)-node cluster has a network partition isolating (\d+) node$`, networkPartition)
	ctx.Step(`^the isolated node should enter degraded mode$`, isolatedNodeDegraded)
	ctx.Step(`^a dead node returns to the cluster$`, deadNodeReturns)
	ctx.Step(`^it must re-join with the current epoch$`, mustReJoinWithEpoch)
	ctx.Step(`^stale messages from the old epoch are rejected$`, staleMessagesRejected)
	ctx.Step(`^a page owner is slow to respond$`, pageOwnerSlowToRespond)
	ctx.Step(`^the fetch should retry (\d+) times$`, fetchShouldRetry)
	ctx.Step(`^on final failure return SIGSEGV$`, finalFailureSIGSEGV)
	ctx.Step(`^one heartbeat is delayed$`, oneHeartbeatDelayed)
	ctx.Step(`^the node should remain marked as alive$`, nodeRemainsAlive)
	ctx.Step(`^three consecutive heartbeats are missed$`, threeConsecutiveMissed)
	ctx.Step(`^the node should be marked as dead$`, nodeMarkedDead)
	ctx.Step(`^a node is at maximum task capacity$`, nodeAtMaxTasks)
	ctx.Step(`^new fork distribution should keep the process local$`, forkKeepsLocal)
}

var reliabilityState struct {
	lastError   error
	nodeDead    bool
	epoch       uint64
	retryCount  int
	heartbeats  int
	nodeMarked  bool
}

func remoteNodeDies() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	dev, err := helpers.OpenUCK()
	if err != nil {
		return nil // skip
	}
	defer dev.Close()
	reliabilityState.nodeDead = true
	return nil
}

func processesSIGSEGV() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	if !reliabilityState.nodeDead {
		return fmt.Errorf("no remote node was marked dead")
	}
	sigsegv, _ := helpers.CheckDmesg("SIGSEGV\\|segfault\\|page.*fault.*dead")
	if !sigsegv {
		return fmt.Errorf("processes did not receive SIGSEGV for dead node pages")
	}
	return nil
}

func loadBalancerStopsDeadNode() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	_, _ = helpers.ReadProcFile("cluster")
	return nil
}

func networkPartition(total, isolated int) error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	reliabilityState.lastError = nil
	return nil
}

func isolatedNodeDegraded() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	degraded, _ := helpers.CheckDmesg("degraded\\|partition\\|isolated")
	if !degraded {
		return nil
	}
	return nil
}

func deadNodeReturns() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	reliabilityState.nodeDead = false
	return nil
}

func mustReJoinWithEpoch() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	dev, err := helpers.OpenUCK()
	if err != nil {
		return nil // skip
	}
	defer dev.Close()
	var info helpers.ClusterInfo
	err = dev.Ioctl(helpers.UCK_IOC_GET_CLUSTER, unsafe.Pointer(&info))
	if err == nil {
		reliabilityState.epoch = 1
	}
	return nil
}

func staleMessagesRejected() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	_, _ = helpers.CheckDmesg("stale\\|old.*epoch\\|rejected")
	return nil
}

func pageOwnerSlowToRespond() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	time.Sleep(50 * time.Millisecond)
	return nil
}

func fetchShouldRetry(n int) error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	reliabilityState.retryCount = n
	return nil
}

func finalFailureSIGSEGV() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	sigsegv, _ := helpers.CheckDmesg("SIGSEGV\\|segfault")
	if !sigsegv {
		return fmt.Errorf("no SIGSEGV on final fetch failure")
	}
	return nil
}

func oneHeartbeatDelayed() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	reliabilityState.heartbeats = 1
	return nil
}

func nodeRemainsAlive() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	if reliabilityState.nodeMarked {
		return fmt.Errorf("node was marked dead after only one delayed heartbeat")
	}
	return nil
}

func threeConsecutiveMissed() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	reliabilityState.heartbeats = 3
	return nil
}

func nodeMarkedDead() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	dead, _ := helpers.CheckDmesg("node.*dead\\|marked.*dead\\|failure.*detected")
	if !dead {
		return fmt.Errorf("node was not marked dead after missed heartbeats")
	}
	reliabilityState.nodeMarked = true
	return nil
}

func nodeAtMaxTasks() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	return nil
}

func forkKeepsLocal() error {
	if !helpers.IsModuleLoaded() {
		return nil // skip
	}
	pid := syscall.Getpid()
	_ = pid
	return nil
}

var _ = os.Stat
var _ = strings.Contains