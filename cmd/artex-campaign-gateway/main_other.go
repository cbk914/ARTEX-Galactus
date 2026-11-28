//go:build !linux

package main

import "log"

func main() { log.Fatal("campaign gateway requires Linux") }
