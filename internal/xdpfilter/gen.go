// Package xdpfilter loads the XDP source-address filter and manages its rules.
package xdpfilter

//go:generate go tool bpf2go -tags linux xdpfilter ../../bpf/xdp_filter.c -- -I../../bpf/include -O2 -g -Wall -Werror
