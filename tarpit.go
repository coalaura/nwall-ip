package main

import (
	"errors"
	"fmt"
	"os"
)

func checkFirewallSupport(action BlockAction) error {
	if action != BlockActionTarpit {
		return nil
	}

	binaries := []string{"iptables", "ip6tables"}

	for _, binary := range binaries {
		err := probeIPTablesTarget(binary, "filter", "TARPIT")
		if err != nil {
			return fmt.Errorf("block_action tarpit requires working xtables-addons TARPIT support for %s: %w", binary, err)
		}

		err = probeIPTablesTarget(binary, "raw", "CT", "--notrack")
		if err != nil {
			return fmt.Errorf("block_action tarpit requires CT --notrack support for %s: %w", binary, err)
		}
	}

	return nil
}

func probeIPTablesTarget(binary, table, target string, options ...string) (returnErr error) {
	chain := fmt.Sprintf("nwall-check-%d", os.Getpid())

	// An unreferenced chain verifies userspace and kernel support without handling live traffic.
	err := runCommand(nil, binary, "-w", "-t", table, "-N", chain)
	if err != nil {
		return err
	}

	defer func() {
		flushErr := runCommand(nil, binary, "-w", "-t", table, "-F", chain)
		deleteErr := runCommand(nil, binary, "-w", "-t", table, "-X", chain)
		returnErr = errors.Join(returnErr, flushErr, deleteErr)
	}()

	args := make([]string, 0, 9+len(options))
	args = append(args, "-w", "-t", table, "-A", chain, "-p", "tcp", "-j", target)
	args = append(args, options...)

	return runCommand(nil, binary, args...)
}

func configureNoTrack(binary, setName string) error {
	err := prepareIPTablesChain(binary, "raw", firewallRawInput)
	if err != nil {
		return err
	}

	// Match only local destinations so forwarded traffic keeps its normal conntrack behavior.
	err = runCommand(nil, binary, "-w", "-t", "raw", "-A", firewallRawInput, "-p", "tcp", "-m", "set", "--match-set", setName, "src", "-m", "multiport", "--dports", "80,443", "-m", "addrtype", "--dst-type", "LOCAL", "-j", "CT", "--notrack")
	if err != nil {
		return err
	}

	err = prepareIPTablesChain(binary, "raw", firewallRawOutput)
	if err != nil {
		return err
	}

	// Replies also traverse conntrack; keep both directions stateless.
	err = runCommand(nil, binary, "-w", "-t", "raw", "-A", firewallRawOutput, "-p", "tcp", "-m", "set", "--match-set", setName, "dst", "-m", "multiport", "--sports", "80,443", "-j", "CT", "--notrack")
	if err != nil {
		return err
	}

	err = replaceIPTablesJump(binary, "raw", "OUTPUT", firewallRawOutput)
	if err != nil {
		return err
	}

	return replaceIPTablesJump(binary, "raw", "PREROUTING", firewallRawInput)
}

func removeNoTrack(binary string) error {
	inputErr := removeIPTablesChain(binary, "raw", "PREROUTING", firewallRawInput)
	outputErr := removeIPTablesChain(binary, "raw", "OUTPUT", firewallRawOutput)

	return errors.Join(inputErr, outputErr)
}
