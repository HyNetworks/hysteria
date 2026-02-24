//go:build !linux

package cmd

import "errors"

// The server route pin does nothing off Linux.
//
// The three functions here are build-tagged no-ops, because the implementation
// is netlink, and netlink does not build anywhere else -- while this binary
// does. Nothing reaches these functions in practice: the ledger path comes from
// HYSTERIA_PPP_ROUTE, which only the OpenWrt protocol handler sets, and without
// it pinServerRoute returns before it asks the platform anything. They return an
// error and do not succeed quietly, so that a caller which reaches them past
// that gate is told in the log and does not believe it has a pin.

var errRoutePinUnsupported = errors.New("the server route pin is only implemented on Linux")

func routeParents(int) ([]routeCandidate, error) { return nil, errRoutePinUnsupported }

func routeInstall(routePlan) error { return errRoutePinUnsupported }

func routeRemove(routePin) error { return errRoutePinUnsupported }
