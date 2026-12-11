.PHONY: demo

demo:
	go build -o demo_bin \
		-gcflags="all=-dwarflocationlists=true -N -l" \
		-ldflags="-w=0 -s=0 -compressdwarf=false" \
		demo/simple_demo.go
	./demo_bin
