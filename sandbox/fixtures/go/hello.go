package main

//go:noinline
func showBanner(text string) {
	println(text)
}

func main() {
	showBanner("CRAWLER-HARMLESS-GO-FIXTURE")
}
