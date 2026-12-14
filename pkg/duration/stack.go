//go:build !go1.27

package duration

import "unsafe"


const MaxStackDepth = 32



const maxFrameGap = 1 << 24

//go:nocheckptr
func readWord(addr uint64) uint64 {
	return *(*uint64)(unsafe.Pointer(uintptr(addr)))
}















func captureStack(dst *[MaxStackDepth]uint64, hitPC, bp, sp, stackHi uint64, atReturn bool) int {
	dst[0] = hitPC
	n := 1

	var retAddr, nextBP, prev uint64
	if atReturn {
		if sp&7 != 0 || sp+8 > stackHi {
			return n
		}
		retAddr = readWord(sp)
		nextBP = bp
		prev = sp
	} else {
		if bp&7 != 0 || bp < sp || bp+16 > stackHi {
			return n
		}
		retAddr = readWord(bp + 8)
		nextBP = readWord(bp)
		prev = bp
	}

	for n < MaxStackDepth {
		if retAddr == 0 {
			break
		}
		dst[n] = retAddr
		n++

		if nextBP == 0 || nextBP&7 != 0 || nextBP <= prev || nextBP-prev > maxFrameGap || nextBP+16 > stackHi {
			break
		}
		retAddr = readWord(nextBP + 8)
		prev = nextBP
		nextBP = readWord(nextBP)
	}
	return n
}
