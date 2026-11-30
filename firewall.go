package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

const (
	defaultBlockScore = uint64(10)
	firewallGroupName = "nwall"
	firewallIPv6Set   = "nwall6"
	firewallRawInput  = "nwall-in"
	firewallRawOutput = "nwall-out"
)

func ApplyFirewall(results []IPResult, whitelist map[netip.Addr]struct{}, minimumScore uint64, action BlockAction) error {
	ipv4Addresses := make([]netip.Addr, 0, len(results))
	ipv6Addresses := make([]netip.Addr, 0)

	for _, result := range results {
		if !ShouldBlock(result, whitelist, minimumScore) {
			continue
		}

		if result.Addr.Is4() {
			ipv4Addresses = append(ipv4Addresses, result.Addr)
		} else {
			ipv6Addresses = append(ipv6Addresses, result.Addr)
		}
	}

	err := replaceIPSet(firewallGroupName, "inet", ipv4Addresses)
	if err != nil {
		return err
	}

	err = replaceIPSet(firewallIPv6Set, "inet6", ipv6Addresses)
	if err != nil {
		return err
	}

	err = configureIPTables("iptables", firewallGroupName, action)
	if err != nil {
		return err
	}

	err = configureIPTables("ip6tables", firewallIPv6Set, action)
	if err != nil {
		return err
	}

	return nil
}

func ShouldBlock(result IPResult, whitelist map[netip.Addr]struct{}, minimumScore uint64) bool {
	if result.Score < minimumScore {
		return false
	}

	_, whitelisted := whitelist[result.Addr.Unmap()]

	return !whitelisted
}

func replaceIPSet(setName, family string, addresses []netip.Addr) error {
	stagingName := setName + "-new"

	err := runCommand(nil, "ipset", "create", setName, "hash:ip", "family", family, "-exist")
	if err != nil {
		return err
	}

	err = runCommand(nil, "ipset", "create", stagingName, "hash:ip", "family", family, "-exist")
	if err != nil {
		return err
	}

	err = runCommand(nil, "ipset", "flush", stagingName)
	if err != nil {
		return err
	}

	if len(addresses) > 0 {
		var input strings.Builder

		for _, addr := range addresses {
			fmt.Fprintf(&input, "add %s %s\n", stagingName, addr)
		}

		err = runCommand(strings.NewReader(input.String()), "ipset", "restore")
		if err != nil {
			return err
		}
	}

	// Swap makes the replacement atomic: nwall never contains a partially populated list and the old contents move into the staging set.
	err = runCommand(nil, "ipset", "swap", setName, stagingName)
	if err != nil {
		return err
	}

	err = runCommand(nil, "ipset", "destroy", stagingName)
	if err != nil {
		return err
	}

	return nil
}

func configureIPTables(binary, setName string, action BlockAction) error {
	target := "DROP"

	if action == BlockActionTarpit {
		err := configureNoTrack(binary, setName)
		if err != nil {
			return err
		}

		target = "TARPIT"
	}

	err := prepareIPTablesChain(binary, "filter", firewallGroupName)
	if err != nil {
		return err
	}

	err = runCommand(nil, binary, "-w", "-A", firewallGroupName, "-p", "tcp", "-m", "set", "--match-set", setName, "src", "-m", "multiport", "--dports", "80,443", "-j", target)
	if err != nil {
		return err
	}

	err = runCommand(nil, binary, "-w", "-A", firewallGroupName, "-p", "udp", "-m", "set", "--match-set", setName, "src", "-m", "multiport", "--dports", "80,443", "-j", "DROP")
	if err != nil {
		return err
	}

	err = replaceIPTablesJump(binary, "filter", "INPUT", firewallGroupName)
	if err != nil {
		return err
	}

	if action != BlockActionTarpit {
		return removeNoTrack(binary)
	}

	return nil
}

func removeFirewall() error {
	var returnErr error

	err := removeIPTables("iptables")
	if err != nil {
		returnErr = errors.Join(returnErr, err)
	}

	err = removeIPTables("ip6tables")
	if err != nil {
		returnErr = errors.Join(returnErr, err)
	}

	setNames := []string{
		firewallGroupName + "-new",
		firewallIPv6Set + "-new",
		firewallGroupName,
		firewallIPv6Set,
	}

	for _, setName := range setNames {
		err = removeIPSet(setName)
		if err != nil {
			returnErr = errors.Join(returnErr, err)
		}
	}

	if returnErr != nil {
		return returnErr
	}

	fmt.Println("Removed all nwall firewall rules and sets.")

	return nil
}

func removeIPTables(binary string) error {
	err := removeIPTablesChain(binary, "filter", "INPUT", firewallGroupName)

	return errors.Join(err, removeNoTrack(binary))
}

func prepareIPTablesChain(binary, table, chain string) error {
	exists, err := commandSucceeds(binary, "-w", "-t", table, "-S", chain)
	if err != nil {
		return err
	}

	if !exists {
		return runCommand(nil, binary, "-w", "-t", table, "-N", chain)
	}

	return runCommand(nil, binary, "-w", "-t", table, "-F", chain)
}

func replaceIPTablesJump(binary, table, parent, chain string) error {
	err := removeIPTablesJumps(binary, table, parent, chain)
	if err != nil {
		return err
	}

	return runCommand(nil, binary, "-w", "-t", table, "-I", parent, "1", "-j", chain)
}

func removeIPTablesJumps(binary, table, parent, chain string) error {
	// Remove duplicate jumps left by previous executions.
	for {
		exists, err := commandSucceeds(binary, "-w", "-t", table, "-C", parent, "-j", chain)
		if err != nil {
			return err
		}

		if !exists {
			break
		}

		err = runCommand(nil, binary, "-w", "-t", table, "-D", parent, "-j", chain)
		if err != nil {
			return err
		}
	}

	return nil
}

func removeIPTablesChain(binary, table, parent, chain string) error {
	exists, err := commandSucceeds(binary, "-w", "-t", table, "-S", chain)
	if err != nil {
		return err
	}

	if !exists {
		return nil
	}

	// iptables-nft rejects a jump check when its target chain does not exist.
	err = removeIPTablesJumps(binary, table, parent, chain)
	if err != nil {
		return err
	}

	err = runCommand(nil, binary, "-w", "-t", table, "-F", chain)
	if err != nil {
		return err
	}

	err = runCommand(nil, binary, "-w", "-t", table, "-X", chain)
	if err != nil {
		return err
	}

	return nil
}

func removeIPSet(setName string) error {
	output, err := runCommandOutput(nil, "ipset", "list", "-name")
	if err != nil {
		return err
	}

	if !slices.Contains(strings.Fields(string(output)), setName) {
		return nil
	}

	err = runCommand(nil, "ipset", "destroy", setName)
	if err != nil {
		return err
	}

	return nil
}
