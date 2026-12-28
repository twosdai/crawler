package main

import "miner/pool"

//go:noinline
func showBanner(text string) {
	pool.Banner(text)
}

func main() {
	showBanner("CRAWLER-HARMLESS-GO-FIXTURE")
}
